//! Runs real clients against a real server.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod hostile_server;
mod identity_provider;
mod push_service;

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use hostile_server::HostileServer;
use identity_provider::IdentityProvider;
use push_service::PushService;
use tempfile::TempDir;
use tokio::runtime::Runtime;
use vault_client::{
    Attachment, Client, DeviceRequest, EmergencySettings, Error, ErrorCode, Hash, Http, Id,
    Invitation, Kit, ManagedSetup, NewLogin, OrgRole, OrgSso, OrganizationInfo, PasswordKind,
    RegistrationMode, Role, SecretKey, Transport,
};
use vault_crypto::opaque::{Credential, Login};
use vault_crypto::{Identity, KeyBundle, Level, PasswordInput, Share, VaultKey};
use vault_model::ItemList;
use vault_protocol as api;
use vault_server::{App, Config, Database, backup};
use vault_state::{Kind, Manifest, Member, MemberList, Signed};

const PASSWORD: &str = "correct horse battery staple";
const NEW_PASSWORD: &str = "seven purple lamps in winter";
/// In bytes. Large enough for all tests that don't fill it on purpose.
const STORAGE_LIMIT: u64 = 32 << 20;

struct Server {
    directory: TempDir,
    database: PathBuf,
    runtime: Option<Runtime>,
    app: Arc<App>,
    url: String,
    issuers: Vec<String>,
}

impl Server {
    fn new(registration: RegistrationMode) -> Server {
        Self::with(registration, Vec::new(), None)
    }

    fn with_issuers(registration: RegistrationMode, issuers: Vec<String>) -> Server {
        Self::with(registration, issuers, None)
    }

    fn with(
        registration: RegistrationMode,
        issuers: Vec<String>,
        push_relay: Option<String>,
    ) -> Server {
        let directory = TempDir::new().unwrap();
        let database = directory.path().join("vault.db");
        let (runtime, app, url) =
            Self::run(&database, registration, "127.0.0.1:0", &issuers, push_relay);
        Server {
            directory,
            database,
            runtime: Some(runtime),
            app,
            url,
            issuers,
        }
    }

    fn run(
        database: &Path,
        registration: RegistrationMode,
        address: &str,
        issuers: &[String],
        push_relay: Option<String>,
    ) -> (Runtime, Arc<App>, String) {
        let config = Config {
            registration,
            behind_proxy: false,
            storage_limit: STORAGE_LIMIT,
            sso_issuers: issuers.to_vec(),
            push_relay,
        };
        let app = App::new(Database::open(database).unwrap(), config).unwrap();
        let runtime = Runtime::new().unwrap();
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind(address))
            .unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        runtime.spawn(vault_server::serve(app.clone(), listener));
        (runtime, app, url)
    }

    /// Reads a number from the database.
    fn count(&self, query: &str) -> i64 {
        let connection = rusqlite::Connection::open(&self.database).unwrap();
        connection.query_row(query, [], |row| row.get(0)).unwrap()
    }

    /// Creates a backup and returns what is needed to restore it.
    fn back_up(&self) -> (PathBuf, PathBuf) {
        let identity = age::pq::Identity::generate();
        let identity_file = self.directory.path().join("identity.txt");
        let text = age::secrecy::ExposeSecret::expose_secret(&identity.to_string()).to_owned();
        std::fs::write(&identity_file, format!("# comment\n{text}\n")).unwrap();
        let backups = self.directory.path().join("backups");
        let backup = self
            .app
            .back_up(&backups, &identity.to_public().to_string())
            .unwrap();
        backup::check_stored(&backup).unwrap();
        (backup, identity_file)
    }

    /// Replaces the server by one with the contents of a backup.
    fn restore(&mut self, (backup, identity): &(PathBuf, PathBuf)) {
        self.runtime.take().unwrap().shutdown_background();
        self.database = self.directory.path().join("restored.db");
        backup::restore(backup, identity, &self.database).unwrap();
        let address = self.url.strip_prefix("http://").unwrap().to_owned();
        // The old listener may need a moment to go away.
        std::thread::sleep(std::time::Duration::from_millis(200));
        let (runtime, app, _) = Self::run(
            &self.database,
            RegistrationMode::Open,
            &address,
            &self.issuers,
            None,
        );
        self.runtime = Some(runtime);
        self.app = app;
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

struct Device {
    directory: TempDir,
    client: Client,
}

impl std::ops::Deref for Device {
    type Target = Client;

    fn deref(&self) -> &Client {
        &self.client
    }
}

impl std::ops::DerefMut for Device {
    fn deref_mut(&mut self) -> &mut Client {
        &mut self.client
    }
}

fn register(server: &Server, email: &str) -> (Device, Kit) {
    let directory = TempDir::new().unwrap();
    let kit = Kit::generate().unwrap();
    let client =
        Client::register(directory.path(), &server.url, email, PASSWORD, &kit, None).unwrap();
    (Device { directory, client }, kit)
}

fn sign_in(server: &Server, email: &str, secret_key: &SecretKey) -> Device {
    let directory = TempDir::new().unwrap();
    let client =
        Client::sign_in(directory.path(), &server.url, email, PASSWORD, secret_key).unwrap();
    Device { directory, client }
}

fn add_login(client: &mut Client, vault: &Hash, title: &str, password: &str) -> Id {
    client
        .create_item(vault, |item| {
            item.set_text("type", "login")?;
            item.set_text("title", title)?;
            item.set_text("password", password)
        })
        .unwrap()
}

fn set(client: &mut Client, vault: &Hash, id: &Id, name: &str, value: &str) {
    client
        .edit_item(vault, id, |item| item.set_text(name, value))
        .unwrap();
}

fn text(client: &Client, vault: &Hash, id: &Id, name: &str) -> String {
    let item = client.item(vault, id).unwrap();
    item.text(name).unwrap_or_default().to_owned()
}

fn titles(client: &Client, vault: &Hash) -> Vec<String> {
    let mut titles: Vec<String> = client
        .items(vault)
        .unwrap()
        .map(|(_, item)| item.text("title").unwrap().to_owned())
        .collect();
    titles.sort();
    titles
}

/// Syncs without any problem.
fn sync(client: &mut Client) {
    let report = client.sync().unwrap();
    assert!(report.problems.is_empty(), "{:?}", report.problems);
    assert!(client.vaults().iter().all(|v| !v.has_changes));
}

#[test]
fn items_reach_other_devices() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, kit) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    let id = add_login(&mut a, &home, "Mail", "first");
    sync(&mut a);

    let mut b = sign_in(&server, "Ada@example.org ", &kit.secret_key);
    assert_eq!(b.home(), Some(home));
    assert_eq!(b.vaults()[0].name, "Personal");
    assert_eq!(text(&b, &home, &id, "password"), "first");

    let watcher = a.watcher();
    let waiting = std::thread::spawn(move || watcher.wait());
    set(&mut b, &home, &id, "password", "second");
    sync(&mut b);
    assert!(waiting.join().unwrap().unwrap());
    sync(&mut a);
    assert_eq!(text(&a, &home, &id, "password"), "second");
    assert_eq!(a.devices().len(), 2);

    b.delete_item(&home, &id).unwrap();
    sync(&mut b);
    sync(&mut a);
    assert!(titles(&a, &home).is_empty());
    a.restore_item(&home, &id).unwrap();
    sync(&mut a);
    sync(&mut b);
    assert_eq!(titles(&b, &home), ["Mail"]);
}

/// Goes through the exchange until the new device can sign in.
fn pair(server: &Server, client: &mut Client) -> DeviceRequest {
    let mut offer = client.offer_device().unwrap();
    let (url, code) = (server.url.clone(), offer.code());
    let request = std::thread::spawn(move || DeviceRequest::new(&url, &code).unwrap());
    let number = offer.wait().unwrap().unwrap();
    let (mut request, same_number) = request.join().unwrap();
    assert_eq!(number, same_number);
    offer.approve().unwrap();
    assert_eq!(request.wait().unwrap().unwrap(), client.email());

    // The code works once.
    assert!(matches!(
        DeviceRequest::new(&server.url, &offer.code()),
        Err(Error::NotFound)
    ));
    request
}

#[test]
fn devices_are_set_up_by_another_one() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, _) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    for title in ["Bank", "Mail"] {
        add_login(&mut a, &home, title, "x");
        sync(&mut a);
    }
    let family = a.create_vault("Family").unwrap();

    let request = pair(&server, &mut a);
    // Changes in the meantime do not matter.
    add_login(&mut a, &family, "Router", "x");
    sync(&mut a);
    let directory = TempDir::new().unwrap();
    assert!(matches!(
        request.sign_in(directory.path(), "wrong password"),
        Err(Error::WrongPassword)
    ));
    let client = request.sign_in(directory.path(), PASSWORD).unwrap();
    assert_eq!(titles(&client, &home), ["Bank", "Mail"]);
    assert_eq!(titles(&client, &family), ["Router"]);
    assert_eq!(client.devices().len(), 2);
    drop(client);
    Client::unlock(directory.path(), PASSWORD).unwrap();

    assert!(matches!(
        DeviceRequest::new(&server.url, "0000-0000-0000-0000"),
        Err(Error::Refused(ErrorCode::NotFound))
    ));
}

#[test]
fn servers_cannot_show_old_states_to_a_new_device() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut a, _) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    let old = server.directory.path().join("old.db");
    std::fs::copy(&server.database, &old).unwrap();
    let log = |path: &Path| PathBuf::from(format!("{}-wal", path.display()));
    if log(&server.database).exists() {
        std::fs::copy(log(&server.database), log(&old)).unwrap();
    }

    add_login(&mut a, &home, "Mail", "x");
    let request = pair(&server, &mut a);
    server.runtime.take().unwrap().shutdown_background();
    std::thread::sleep(std::time::Duration::from_millis(200));
    let address = server.url.strip_prefix("http://").unwrap();
    let (runtime, app, _) = Server::run(&old, RegistrationMode::Open, address, &[], None);
    server.runtime = Some(runtime);
    server.app = app;

    let directory = TempDir::new().unwrap();
    assert!(matches!(
        request.sign_in(directory.path(), PASSWORD),
        Err(Error::VaultFork(vault)) if vault == home
    ));
    assert!(!Client::exists(directory.path()).unwrap());
    // The device has not become a part of the account.
    assert_eq!(server.count("SELECT count(*) FROM account_states"), 1);
}

#[test]
fn offline_edits_are_merged_and_survive_a_restart() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, kit) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    let id = add_login(&mut a, &home, "Mail", "old");
    sync(&mut a);
    let mut b = sign_in(&server, "ada@example.org", &kit.secret_key);

    set(&mut a, &home, &id, "username", "ada");
    set(&mut b, &home, &id, "password", "new");
    add_login(&mut b, &home, "Bank", "x");

    let Device { directory, client } = b;
    assert!(matches!(
        Client::unlock(directory.path(), PASSWORD),
        Err(Error::InUse)
    ));
    drop(client);
    assert!(matches!(
        Client::unlock(directory.path(), "wrong password"),
        Err(Error::WrongPassword)
    ));
    let client = Client::unlock(directory.path(), PASSWORD).unwrap();
    let mut b = Device { directory, client };

    sync(&mut a);
    sync(&mut b);
    sync(&mut a);
    for client in [&a, &b] {
        assert_eq!(text(client, &home, &id, "username"), "ada");
        assert_eq!(text(client, &home, &id, "password"), "new");
        assert_eq!(titles(client, &home), ["Bank", "Mail"]);
    }
}

#[test]
fn wrong_credentials_are_rejected() {
    let server = Server::new(RegistrationMode::Open);
    let (_a, kit) = register(&server, "ada@example.org");
    let try_sign_in = |email: &str, password: &str, key: &SecretKey| {
        let directory = TempDir::new().unwrap();
        Client::sign_in(directory.path(), &server.url, email, password, key).err()
    };
    let other = SecretKey::generate().unwrap();
    for result in [
        try_sign_in("ada@example.org", "wrong", &kit.secret_key),
        try_sign_in("ada@example.org", PASSWORD, &other),
        try_sign_in("nobody@example.org", PASSWORD, &kit.secret_key),
    ] {
        assert!(matches!(result, Some(Error::WrongPassword)), "{result:?}");
    }

    let directory = TempDir::new().unwrap();
    let result = Client::register(
        directory.path(),
        &server.url,
        "ada@example.org",
        PASSWORD,
        &kit,
        None,
    );
    assert!(matches!(
        result.err(),
        Some(Error::Refused(ErrorCode::Taken))
    ));
    let result = Client::register(
        directory.path(),
        &server.url,
        "bob@example.org",
        "password1234",
        &kit,
        None,
    );
    assert!(matches!(result.err(), Some(Error::WeakPassword)));
}

#[test]
fn invites_work_once() {
    let server = Server::new(RegistrationMode::Invite);
    let code = Database::open(&server.database)
        .unwrap()
        .create_invite()
        .unwrap();
    let kit = Kit::generate().unwrap();
    let register = |email: &str, invite: Option<&str>| {
        let directory = TempDir::new().unwrap();
        Client::register(directory.path(), &server.url, email, PASSWORD, &kit, invite)
            .map(drop)
            .err()
    };
    let closed = |result| matches!(result, Some(Error::Refused(ErrorCode::RegistrationClosed)));
    assert!(closed(register("ada@example.org", None)));
    assert!(register("ada@example.org", Some(&code)).is_none());
    assert!(closed(register("bob@example.org", Some(&code))));
}

#[test]
fn password_change_rotates_everything() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, kit) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    let id = add_login(&mut a, &home, "Mail", "secret");
    sync(&mut a);
    let mut b = sign_in(&server, "ada@example.org", &kit.secret_key);
    set(&mut b, &home, &id, "username", "offline edit");

    let new_kit = Kit {
        secret_key: kit.secret_key.clone(),
        recovery_key: Kit::generate().unwrap().recovery_key,
    };
    assert!(matches!(
        a.change_password("wrong", NEW_PASSWORD, &new_kit),
        Err(Error::WrongPassword)
    ));
    a.change_password(PASSWORD, NEW_PASSWORD, &new_kit).unwrap();
    set(&mut a, &home, &id, "notes", "after");
    sync(&mut a);

    // The other device lost its session and needs the new password.
    assert!(matches!(
        b.sync(),
        Err(Error::Refused(ErrorCode::Unauthorized))
    ));
    assert!(matches!(
        b.reconnect(PASSWORD, None),
        Err(Error::WrongPassword)
    ));
    b.reconnect(NEW_PASSWORD, None).unwrap();
    sync(&mut b);
    sync(&mut a);
    for client in [&a, &b] {
        assert_eq!(text(client, &home, &id, "username"), "offline edit");
        assert_eq!(text(client, &home, &id, "notes"), "after");
    }

    // Unlocking uses the new password as well.
    let Device { directory, client } = b;
    drop(client);
    assert!(Client::unlock(directory.path(), PASSWORD).is_err());
    assert!(Client::unlock(directory.path(), NEW_PASSWORD).is_ok());

    // A forgotten password must not block the device.
    Client::remove(directory.path()).unwrap();
    assert!(!Client::exists(directory.path()).unwrap());
}

#[test]
fn quick_keys_unlock_until_the_password_changes() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, kit) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    let id = add_login(&mut a, &home, "Mail", "secret");
    let replaced = a.create_quick_key().unwrap();
    let key = a.create_quick_key().unwrap();
    a.reconnect(PASSWORD, None).unwrap();

    // Works while the account is in use, but only for reading.
    let path = a.directory.path().to_owned();
    let mut reader = Client::read_quick(&path, &key).unwrap();
    assert_eq!(text(&reader, &home, &id, "password"), "secret");
    assert!(matches!(
        reader.edit_item(&home, &id, |item| item.set_text("password", "x")),
        Err(Error::InUse)
    ));
    assert!(matches!(reader.clear(), Err(Error::InUse)));
    assert!(matches!(Client::remove(&path), Err(Error::InUse)));
    assert!(Client::read(&path, PASSWORD).is_ok());
    let wrong = |result: Result<Client, Error>| matches!(result, Err(Error::WrongPassword));
    assert!(wrong(Client::read(&path, NEW_PASSWORD)));
    assert!(wrong(Client::read_quick(&path, &replaced)));

    let Device { directory, client } = a;
    drop(client);
    let client = Client::unlock_quick(&path, &key).unwrap();
    let mut a = Device { directory, client };
    a.change_password(PASSWORD, NEW_PASSWORD, &kit).unwrap();
    assert!(wrong(Client::read_quick(&path, &key)));

    let key = a.create_quick_key().unwrap();
    a.delete_quick_key().unwrap();
    assert!(wrong(Client::read_quick(&path, &key)));
}

#[test]
fn recovery_replaces_all_credentials() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, kit) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    let id = add_login(&mut a, &home, "Mail", "secret");
    sync(&mut a);

    let new_kit = Kit::generate().unwrap();
    let recover = |key| {
        let directory = TempDir::new().unwrap();
        Client::recover(
            directory.path(),
            &server.url,
            "ada@example.org",
            key,
            NEW_PASSWORD,
            &new_kit,
        )
        .map(|client| Device { directory, client })
    };
    let c = recover(&kit.recovery_key).unwrap();
    assert_eq!(text(&c, &home, &id, "password"), "secret");
    assert!(matches!(
        recover(&kit.recovery_key).err(),
        Some(Error::WrongPassword)
    ));

    // The old device needs both the new password and the new Secret Key.
    assert!(a.reconnect(NEW_PASSWORD, None).is_err());
    a.reconnect(NEW_PASSWORD, Some(&new_kit.secret_key))
        .unwrap();
    sync(&mut a);
}

#[test]
fn removed_devices_lose_access() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, kit) = register(&server, "ada@example.org");
    let mut b = sign_in(&server, "ada@example.org", &kit.secret_key);
    sync(&mut a);
    let lost = a.devices().iter().find(|(_, own)| !own).unwrap().0;
    let new_kit = Kit::generate().unwrap();
    a.remove_devices(&[lost], PASSWORD, &new_kit).unwrap();
    assert_eq!(a.devices().len(), 1);
    assert!(b.sync().is_err());
    assert!(b.reconnect(PASSWORD, None).is_err());
    assert!(matches!(
        b.reconnect(PASSWORD, Some(&new_kit.secret_key)),
        Err(Error::DeviceRemoved)
    ));
}

/// Makes two people trust each other.
fn introduce(a: &mut Client, b: &mut Client) {
    let person = a.find_person(b.email()).unwrap();
    assert_eq!(person.fingerprint, b.fingerprint());
    a.add_contact(&person).unwrap();
    let person = b.find_person(a.email()).unwrap();
    b.add_contact(&person).unwrap();
}

#[test]
fn vaults_are_shared_with_verified_contacts() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, _) = register(&server, "ada@example.org");
    let (mut b, kit) = register(&server, "bob@example.org");
    let family = a.create_vault("Family").unwrap();
    let id = add_login(&mut a, &family, "Router", "one");
    sync(&mut a);

    assert!(matches!(
        a.share_vault(&family, "bob@example.org", Role::Read),
        Err(Error::UnverifiedContact)
    ));
    let person = a.find_person("bob@example.org").unwrap();
    a.add_contact(&person).unwrap();
    let home = a.home().unwrap();
    assert!(matches!(
        a.share_vault(&home, "bob@example.org", Role::Read),
        Err(Error::HomeVault)
    ));
    a.share_vault(&family, "bob@example.org", Role::Read)
        .unwrap();

    // Bob has not verified the owner yet.
    let report = b.sync().unwrap();
    let invitation = Invitation {
        vault_id: family,
        owner: a.fingerprint(),
    };
    assert_eq!(report.invitations, [invitation]);
    assert_eq!(b.vaults().len(), 1);
    introduce(&mut a, &mut b);
    sync(&mut b);
    assert_eq!(text(&b, &family, &id, "password"), "one");
    assert!(matches!(
        b.edit_item(&family, &id, |item| item.set_text("password", "two")),
        Err(Error::NotPermitted)
    ));

    a.share_vault(&family, "bob@example.org", Role::Write)
        .unwrap();
    sync(&mut b);
    set(&mut b, &family, &id, "password", "two");
    sync(&mut b);
    sync(&mut a);
    assert_eq!(text(&a, &family, &id, "password"), "two");

    // Contacts and shares are there on a second device.
    let b2 = sign_in(&server, "bob@example.org", &kit.secret_key);
    assert_eq!(b2.contacts().len(), 1);
    assert_eq!(titles(&b2, &family), ["Router"]);

    // Bob's password change does not depend on Ada.
    let new_kit = Kit::generate().unwrap();
    b.change_password(PASSWORD, NEW_PASSWORD, &new_kit).unwrap();
    sync(&mut b);
    assert_eq!(titles(&b, &family), ["Router"]);
    // Neither does Ada's, which rotates the key of the shared vault.
    let new_kit = Kit::generate().unwrap();
    a.change_password(PASSWORD, NEW_PASSWORD, &new_kit).unwrap();
    set(&mut a, &family, &id, "password", "three");
    sync(&mut a);
    sync(&mut b);
    assert_eq!(text(&b, &family, &id, "password"), "three");

    let bob = person.user_id;
    a.remove_member(&family, &bob).unwrap();
    set(&mut a, &family, &id, "password", "four");
    sync(&mut a);
    b.sync().unwrap();
    let vaults = b.vaults();
    let vault = vaults.iter().find(|v| v.id == family).unwrap();
    assert!(!vault.available);
    assert_eq!(text(&b, &family, &id, "password"), "three");
    b.forget_vault(&family).unwrap();
    assert_eq!(b.vaults().len(), 1);
}

#[test]
fn devices_are_notified_when_a_contact_asks_for_access() {
    let runtime = Runtime::new().unwrap();
    let push_service = PushService::start(&runtime);
    let relay = push_service.start_relay(&runtime);
    let server = Server::with(RegistrationMode::Open, Vec::new(), Some(relay.clone()));
    let info = vault_client::server_info(&server.url).unwrap();
    assert_eq!(info.push_relay, Some(relay.clone()));

    let (mut a, _) = register(&server, "ada@example.org");
    let (mut b, _) = register(&server, "bob@example.org");
    let (ada, bob) = (
        b.find_person("ada@example.org").unwrap(),
        a.find_person("bob@example.org").unwrap(),
    );
    a.add_contact(&bob).unwrap();
    let settings = EmergencySettings {
        days: 7,
        vaults: vec![a.home().unwrap()],
    };
    a.set_emergency_access(&bob.user_id, Some(settings))
        .unwrap();
    sync(&mut b);
    b.add_contact(&ada).unwrap();

    assert!(vault_client::push_handle(&relay, "../other".into(), true).is_err());
    let handle = |token: &str| vault_client::push_handle(&relay, token.into(), true).unwrap();
    let first = handle("AB12");
    assert!(!first.contains("AB12") && !first.contains("ab12"));
    for handle in ["\u{1}".to_owned(), "A".repeat(600)] {
        assert!(matches!(
            a.set_push(Some(handle)),
            Err(Error::Refused(ErrorCode::Invalid))
        ));
    }
    a.set_push(Some(first)).unwrap();
    b.request_emergency_access(&ada.user_id).unwrap();
    let request = push_service.next().unwrap();
    assert_eq!(request.path, "/3/device/ab12");
    assert_eq!(request.topic, "org.example.vault");
    let secrets = ["ada", "bob", "example"];
    assert!(secrets.iter().all(|s| !request.body.contains(s)));
    // Asking again does not disturb anyone.
    b.request_emergency_access(&ada.user_id).unwrap();
    assert!(push_service.next().is_none());

    // The push service does not know this one anymore, so it is not used again.
    a.set_push(Some(handle("dead"))).unwrap();
    for expected in [true, false] {
        a.refuse_emergency_access(&bob.user_id).unwrap();
        b.request_emergency_access(&ada.user_id).unwrap();
        assert_eq!(push_service.next().is_some(), expected);
    }

    a.set_push(Some(handle("ab12"))).unwrap();
    a.set_push(None).unwrap();
    a.refuse_emergency_access(&bob.user_id).unwrap();
    b.request_emergency_access(&ada.user_id).unwrap();
    assert!(push_service.next().is_none());
}

#[test]
fn contacts_get_access_in_an_emergency() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, kit) = register(&server, "ada@example.org");
    let (mut b, _) = register(&server, "bob@example.org");
    let (ada, bob) = (
        b.find_person("ada@example.org").unwrap(),
        a.find_person("bob@example.org").unwrap(),
    );
    a.add_contact(&bob).unwrap();
    let home = a.home().unwrap();
    let family = a.create_vault("Family").unwrap();
    let work = a.create_vault("Work").unwrap();
    add_login(&mut a, &home, "Mail", "x");
    let router = add_login(&mut a, &family, "Router", "x");
    let contents = pattern(Attachment::BLOCK + 1);
    attach(&mut a, &family, &router, "manual.pdf", &contents);
    let settings = |days, vaults: &[Hash]| {
        Some(EmergencySettings {
            days,
            vaults: vaults.to_vec(),
        })
    };
    a.set_emergency_access(&bob.user_id, settings(7, &[home, family]))
        .unwrap();
    assert!(a.emergency_contacts()[0].active);

    sync(&mut b);
    let offer = b.emergency_offers().remove(0);
    assert_eq!((offer.days, offer.vaults, offer.trusted), (7, 2, false));
    assert!(matches!(
        b.use_emergency_access(&ada.user_id),
        Err(Error::UnverifiedContact)
    ));
    b.add_contact(&ada).unwrap();
    assert!(b.emergency_offers()[0].trusted);

    // Nothing without a request, or before the period ends.
    let refused = |result| matches!(result, Err(Error::Refused(ErrorCode::NotFound)));
    assert!(refused(b.use_emergency_access(&ada.user_id)));
    let watcher = a.watcher();
    let waiting = std::thread::spawn(move || watcher.wait());
    b.request_emergency_access(&ada.user_id).unwrap();
    assert!(waiting.join().unwrap().unwrap());
    assert!(refused(b.use_emergency_access(&ada.user_id)));
    sync(&mut a);
    assert!(a.emergency_contacts()[0].available_at.is_some());
    a.refuse_emergency_access(&bob.user_id).unwrap();
    assert!(a.emergency_contacts()[0].available_at.is_none());

    // The keys stay current when they are rotated.
    b.request_emergency_access(&ada.user_id).unwrap();
    let kit = Kit {
        recovery_key: Kit::generate().unwrap().recovery_key,
        ..kit
    };
    a.change_password(PASSWORD, NEW_PASSWORD, &kit).unwrap();
    a.set_emergency_access(&bob.user_id, settings(0, &[home, family]))
        .unwrap();
    let vaults = b.use_emergency_access(&ada.user_id).unwrap();
    assert_eq!(titles(&b, &vaults[0]), ["Mail"]);
    assert_eq!(titles(&b, &vaults[1]), ["Router"]);
    let copy = *b.items(&vaults[1]).unwrap().next().unwrap().0;
    let field = b.item(&vaults[1], &copy).unwrap().fields();
    let file = field
        .filter_map(|(name, value)| Attachment::from_field(name, value))
        .next()
        .unwrap();
    assert!(attached(&b, &vaults[1], &copy, &file.id).unwrap() == contents);
    let names: Vec<String> = b.vaults().into_iter().map(|v| v.name).collect();
    assert!(names.contains(&"ada@example.org – Family".to_owned()));
    sync(&mut b);

    // Other vaults stay out of reach, and removed ones get a new key.
    a.set_emergency_access(&bob.user_id, settings(0, &[work]))
        .unwrap();
    assert_eq!(b.use_emergency_access(&ada.user_id).unwrap().len(), 1);
    a.set_emergency_access(&bob.user_id, None).unwrap();
    assert!(a.emergency_contacts().is_empty());
    assert!(matches!(
        b.use_emergency_access(&ada.user_id),
        Err(Error::NotFound)
    ));
    sync(&mut a);
    assert_eq!(titles(&a, &home), ["Mail"]);
}

fn attach(client: &mut Client, vault: &Hash, item: &Id, name: &str, contents: &[u8]) -> Id {
    client
        .add_attachment(vault, item, name, &mut &*contents)
        .unwrap()
}

fn attached(client: &Client, vault: &Hash, item: &Id, id: &Id) -> Result<Vec<u8>, Error> {
    let attachment = client.attachment(vault, item, id)?;
    client.fetch_attachment(vault, &attachment)?;
    let mut contents = Vec::new();
    client.read_attachment(vault, item, &attachment, &mut contents)?;
    Ok(contents)
}

fn pattern(length: usize) -> Vec<u8> {
    (0..length).map(|i| (i % 251) as u8).collect()
}

#[test]
fn attachments_reach_other_devices() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, kit) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    let id = add_login(&mut a, &home, "Mail", "x");
    let files: Vec<(Id, Vec<u8>)> = [
        0,
        1,
        Attachment::BLOCK,
        Attachment::BLOCK + 1,
        5 * Attachment::BLOCK,
    ]
    .into_iter()
    .map(|length| {
        let contents = pattern(length);
        (attach(&mut a, &home, &id, "scan.pdf", &contents), contents)
    })
    .collect();
    sync(&mut a);

    let mut b = sign_in(&server, "ada@example.org", &kit.secret_key);
    for (file, contents) in &files {
        assert_eq!(b.attachment(&home, &id, file).unwrap().name, "scan.pdf");
        assert!(attached(&b, &home, &id, file).unwrap() == *contents);
    }

    // They survive edits and a rotation by a device that never opened them.
    let mut c = sign_in(&server, "ada@example.org", &kit.secret_key);
    set(&mut c, &home, &id, "username", "ada");
    let kit = Kit {
        recovery_key: Kit::generate().unwrap().recovery_key,
        ..kit
    };
    c.change_password(PASSWORD, NEW_PASSWORD, &kit).unwrap();
    let (file, contents) = &files[3];
    assert!(attached(&c, &home, &id, file).unwrap() == *contents);

    // Removing it on one device removes it for everyone.
    let field = Attachment::field_name(file);
    c.edit_item(&home, &id, |item| item.remove(&field)).unwrap();
    sync(&mut c);
    b.reconnect(NEW_PASSWORD, None).unwrap();
    sync(&mut b);
    assert!(matches!(
        attached(&b, &home, &id, file),
        Err(Error::NotFound)
    ));
    assert!(attached(&b, &home, &id, &files[4].0).unwrap() == files[4].1);
}

#[test]
fn large_attachments_are_refused() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, _) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    let id = add_login(&mut a, &home, "Mail", "x");
    let mut endless = std::io::repeat(7);
    assert!(matches!(
        a.add_attachment(&home, &id, "big", &mut endless),
        Err(Error::Model(_))
    ));
    sync(&mut a);
}

#[test]
fn restored_servers_get_attachments_back() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut a, kit) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    let id = add_login(&mut a, &home, "Mail", "x");
    sync(&mut a);
    let backup = server.back_up();
    let contents = pattern(3 * Attachment::BLOCK);
    let file = attach(&mut a, &home, &id, "scan.pdf", &contents);
    sync(&mut a);
    let mut b = sign_in(&server, "ada@example.org", &kit.secret_key);
    set(&mut b, &home, &id, "username", "ada");
    sync(&mut b);

    // B knows about the file, but does not have it.
    server.restore(&backup);
    b.reconnect(PASSWORD, None).unwrap();
    sync(&mut b);
    assert!(matches!(
        attached(&b, &home, &id, &file),
        Err(Error::Refused(ErrorCode::NotFound))
    ));
    a.reconnect(PASSWORD, None).unwrap();
    sync(&mut a);
    assert_eq!(text(&a, &home, &id, "username"), "ada");
    assert!(attached(&b, &home, &id, &file).unwrap() == contents);
}

#[test]
fn a_new_identity_replaces_own_vaults() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, kit) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    let work = a.create_vault("Work").unwrap();
    let id = add_login(&mut a, &work, "Wiki", "old");
    set(&mut a, &work, &id, "password", "secret");
    let contents = pattern(Attachment::BLOCK + 1);
    attach(&mut a, &work, &id, "scan.pdf", &contents);
    add_login(&mut a, &home, "Mail", "x");
    sync(&mut a);
    let mut b = sign_in(&server, "ada@example.org", &kit.secret_key);
    let old = a.fingerprint();
    let passkey = Client::new_passkey("example.org", "ada", b"1").unwrap();
    Client::read(a.directory.path(), PASSWORD)
        .unwrap()
        .add_passkey(passkey.clone(), None)
        .unwrap();

    let new_kit = Kit::generate().unwrap();
    assert!(matches!(
        a.replace_identity("wrong", NEW_PASSWORD, &new_kit),
        Err(Error::WrongPassword)
    ));
    assert_eq!(a.fingerprint(), old);
    a.replace_identity(PASSWORD, NEW_PASSWORD, &new_kit)
        .unwrap();
    assert_ne!(a.fingerprint(), old);
    assert_eq!(a.devices().len(), 1);
    sync(&mut a);

    // The old vaults are gone, and the new ones have everything.
    let check = |client: &Client| {
        let vaults = client.vaults();
        assert_eq!(vaults.len(), 2);
        assert!(vaults.iter().all(|v| v.id != home && v.id != work));
        let new = vaults.iter().find(|v| v.name == "Work").unwrap().id;
        assert_eq!(titles(client, &new), ["Wiki"]);
        assert_eq!(text(client, &new, &id, "password"), "secret");
        let item = client.item(&new, &id).unwrap();
        assert!(item.history("password").next().is_some());
        let files: Vec<Attachment> = item
            .fields()
            .filter_map(|(name, value)| Attachment::from_field(name, value))
            .collect();
        assert_eq!(files.len(), 1);
        assert!(attached(client, &new, &id, &files[0].id).unwrap() == contents);
        assert!(
            client
                .passkey(&passkey.credential_id, &passkey.rp_id)
                .is_some()
        );
    };
    check(&a);

    // Other devices have to be set up again.
    assert!(matches!(
        b.sync(),
        Err(Error::Refused(ErrorCode::Unauthorized))
    ));
    assert!(b.reconnect(PASSWORD, None).is_err());
    assert!(matches!(
        b.reconnect(NEW_PASSWORD, Some(&new_kit.secret_key)),
        Err(Error::IdentityReplaced)
    ));
    let directory = TempDir::new().unwrap();
    let c = Client::sign_in(
        directory.path(),
        &server.url,
        "ada@example.org",
        NEW_PASSWORD,
        &new_kit.secret_key,
    )
    .unwrap();
    assert_eq!(c.fingerprint(), a.fingerprint());
    check(&c);

    let Device { directory, client } = a;
    drop(client);
    check(&Client::unlock(directory.path(), NEW_PASSWORD).unwrap());
}

#[test]
fn contacts_have_to_verify_a_new_identity() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, _) = register(&server, "ada@example.org");
    let (mut b, _) = register(&server, "bob@example.org");
    introduce(&mut a, &mut b);
    let bob = b.find_person("bob@example.org").unwrap().user_id;
    let family = a.create_vault("Family").unwrap();
    add_login(&mut a, &family, "Router", "x");
    a.share_vault(&family, "bob@example.org", Role::Write)
        .unwrap();
    let club = b.create_vault("Club").unwrap();
    let id = add_login(&mut b, &club, "Shop", "one");
    b.share_vault(&club, "ada@example.org", Role::Write)
        .unwrap();
    let settings = EmergencySettings {
        days: 0,
        vaults: vec![family],
    };
    a.set_emergency_access(&bob, Some(settings)).unwrap();
    sync(&mut a);
    sync(&mut b);

    let new_kit = Kit::generate().unwrap();
    a.replace_identity(PASSWORD, NEW_PASSWORD, &new_kit)
        .unwrap();
    sync(&mut a);
    let vaults = a.vaults();
    let new_family = vaults.iter().find(|v| v.name == "Family").unwrap().id;
    let contact = a.emergency_contacts().remove(0);
    assert_eq!(contact.settings.vaults, [new_family]);
    assert!(contact.active);

    // Bob gets nothing from the new identity until he has compared it.
    let report = b.sync().unwrap();
    assert_eq!(report.invitations.len(), 1);
    assert_eq!(report.invitations[0].owner, a.fingerprint());
    assert_eq!(report.changed_contacts.len(), 1);
    assert_eq!(report.changed_contacts[0].fingerprint, a.fingerprint());
    assert!(!b.emergency_offers()[0].trusted);
    assert!(b.items(&new_family).is_err());

    // A key rotation must not wait for him either.
    set(&mut b, &club, &id, "password", "two");
    b.sync().unwrap();
    b.add_contact(&report.changed_contacts[0]).unwrap();
    let report = b.sync().unwrap();
    assert!(report.changed_contacts.is_empty());
    assert!(report.invitations.is_empty());
    assert_eq!(titles(&b, &new_family), ["Router"]);
    assert!(b.emergency_offers()[0].trusted);

    // Ada has her access to Bob's vault back.
    sync(&mut a);
    assert_eq!(text(&a, &club, &id, "password"), "two");
    set(&mut a, &club, &id, "password", "three");
    sync(&mut a);
    b.sync().unwrap();
    assert_eq!(text(&b, &club, &id, "password"), "three");
    let router = *b.items(&new_family).unwrap().next().unwrap().0;
    set(&mut b, &new_family, &router, "password", "y");
    b.sync().unwrap();
    sync(&mut a);
    assert_eq!(text(&a, &new_family, &router, "password"), "y");
}

#[test]
fn deleted_vaults_disappear_everywhere() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, kit) = register(&server, "ada@example.org");
    let work = a.create_vault("Work").unwrap();
    sync(&mut a);
    let mut b = sign_in(&server, "ada@example.org", &kit.secret_key);
    assert_eq!(b.vaults().len(), 2);
    let home = a.home().unwrap();
    assert!(matches!(a.delete_vault(&home), Err(Error::HomeVault)));
    a.delete_vault(&work).unwrap();
    sync(&mut b);
    for client in [&a, &b] {
        assert_eq!(client.vaults().len(), 1);
    }
}

#[test]
fn restored_servers_catch_up() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut a, kit) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    let id = add_login(&mut a, &home, "Mail", "old");
    sync(&mut a);
    let backup = server.back_up();

    set(&mut a, &home, &id, "password", "new");
    sync(&mut a);
    let work = a.create_vault("Work").unwrap();
    add_login(&mut a, &work, "Wiki", "x");
    sync(&mut a);
    let mut b = sign_in(&server, "ada@example.org", &kit.secret_key);
    set(&mut b, &home, &id, "username", "ada");
    sync(&mut b);

    server.restore(&backup);
    // Nobody can log in before a device has shown the newest state.
    let directory = TempDir::new().unwrap();
    let result = Client::sign_in(
        directory.path(),
        &server.url,
        "ada@example.org",
        PASSWORD,
        &kit.secret_key,
    );
    assert!(matches!(
        result.err(),
        Some(Error::Refused(ErrorCode::ReconcileRequired))
    ));

    assert!(a.sync().is_err());
    a.reconnect(PASSWORD, None).unwrap();
    sync(&mut a);
    // B has seen more than A.
    b.reconnect(PASSWORD, None).unwrap();
    sync(&mut b);
    sync(&mut a);
    for client in [&a, &b] {
        assert_eq!(text(client, &home, &id, "password"), "new");
        assert_eq!(text(client, &home, &id, "username"), "ada");
        assert_eq!(titles(client, &work), ["Wiki"]);
    }
    let c = sign_in(&server, "ada@example.org", &kit.secret_key);
    assert_eq!(titles(&c, &work), ["Wiki"]);
}

#[test]
fn restored_servers_accept_newer_credentials() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut a, kit) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    add_login(&mut a, &home, "Mail", "old");
    sync(&mut a);
    let backup = server.back_up();
    let new_kit = Kit::generate().unwrap();
    a.change_password(PASSWORD, NEW_PASSWORD, &new_kit).unwrap();

    server.restore(&backup);
    a.reconnect(NEW_PASSWORD, None).unwrap();
    sync(&mut a);

    // The credentials from the backup are useless now.
    let directory = TempDir::new().unwrap();
    let old = Client::sign_in(
        directory.path(),
        &server.url,
        "ada@example.org",
        PASSWORD,
        &kit.secret_key,
    );
    assert!(matches!(old.err(), Some(Error::WrongPassword)));
    let new = Client::sign_in(
        directory.path(),
        &server.url,
        "ada@example.org",
        NEW_PASSWORD,
        &new_kit.secret_key,
    )
    .unwrap();
    assert_eq!(titles(&new, &home), ["Mail"]);
}

#[test]
fn diverged_histories_are_merged() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut a, kit) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    let id = add_login(&mut a, &home, "Mail", "old");
    sync(&mut a);
    let mut b = sign_in(&server, "ada@example.org", &kit.secret_key);
    sync(&mut a);
    let backup = server.back_up();

    // Only A sees this change before the server forgets it.
    set(&mut a, &home, &id, "username", "from a");
    sync(&mut a);
    server.restore(&backup);
    b.reconnect(PASSWORD, None).unwrap();
    set(&mut b, &home, &id, "notes", "from b");
    sync(&mut b);

    a.reconnect(PASSWORD, None).unwrap();
    sync(&mut a);
    sync(&mut b);
    for client in [&a, &b] {
        assert_eq!(text(client, &home, &id, "username"), "from a");
        assert_eq!(text(client, &home, &id, "notes"), "from b");
    }
    // A new device can verify the merged history.
    let c = sign_in(&server, "ada@example.org", &kit.secret_key);
    assert_eq!(text(&c, &home, &id, "username"), "from a");
}

#[test]
fn passkeys_get_from_the_extension_into_the_account() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, mut kit) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    let mail = add_login(&mut a, &home, "Mail", "x");
    sync(&mut a);
    let directory = a.directory.path().to_owned();
    let pending = || {
        std::fs::read_dir(directory.join("pending"))
            .unwrap()
            .count()
    };
    let create = |target| {
        let passkey = Client::new_passkey("example.org", "ada", b"1").unwrap();
        let mut reader = Client::read(&directory, PASSWORD).unwrap();
        reader.add_passkey(passkey.clone(), target).unwrap();
        assert!(
            reader
                .passkey(&passkey.credential_id, "example.org")
                .is_some()
        );
        passkey
    };

    // The app is open meanwhile and holds the lock.
    let first = create(None);
    let second = create(Some((home, Some(mail))));
    assert_eq!(pending(), 2);
    assert_eq!(a.passkeys().count(), 0);
    let reader = Client::read(&directory, PASSWORD).unwrap();
    assert_eq!(reader.passkeys().count(), 2);
    assert_eq!(titles(&reader, &home), ["Mail", "example.org"]);

    // A damaged file does no harm.
    std::fs::write(directory.join("pending").join("0"), b"damaged").unwrap();
    sync(&mut a);
    assert_eq!(pending(), 1);
    let item = a.item(&home, &mail).unwrap();
    assert!(item.get(&second.field_name()).is_some());

    // Removed passkeys do not come back.
    a.edit_item(&home, &mail, |item| item.remove(&second.field_name()))
        .unwrap();
    sync(&mut a);
    let b = sign_in(&server, "ada@example.org", &kit.secret_key);
    let stored: Vec<_> = b.passkeys().collect();
    assert_eq!(stored, [first]);

    // A new account key must not make one unreadable.
    let third = create(None);
    kit.recovery_key = Kit::generate().unwrap().recovery_key;
    a.change_password(PASSWORD, NEW_PASSWORD, &kit).unwrap();
    assert!(a.passkey(&third.credential_id, "example.org").is_some());

    // Taken over when the app is unlocked.
    let Device { directory, client } = a;
    drop(client);
    let passkey = Client::new_passkey("example.com", "ada", b"1").unwrap();
    Client::read(directory.path(), NEW_PASSWORD)
        .unwrap()
        .add_passkey(passkey.clone(), None)
        .unwrap();
    drop(Client::unlock(directory.path(), NEW_PASSWORD).unwrap());
    let files = std::fs::read_dir(directory.path().join("pending")).unwrap();
    assert_eq!(files.count(), 1);
    let client = Client::unlock(directory.path(), NEW_PASSWORD).unwrap();
    assert!(
        client
            .passkey(&passkey.credential_id, "example.com")
            .is_some()
    );
}

#[test]
fn own_passkeys_come_before_those_in_shared_vaults() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, _) = register(&server, "ada@example.org");
    let (mut b, _) = register(&server, "bob@example.org");
    introduce(&mut a, &mut b);
    let id = Client::new_passkey("example.org", "ada", b"1")
        .unwrap()
        .credential_id;
    let save = |client: &mut Client, vault: &Hash, rp_id: &str| {
        let mut passkey = Client::new_passkey(rp_id, "ada", b"1").unwrap();
        passkey.credential_id = id.clone();
        client
            .create_item(vault, |item| {
                item.set_text("type", "login")?;
                item.set(&passkey.field_name(), passkey.to_value())
            })
            .unwrap();
        passkey
    };

    // The ids are random, so some of these vaults come before the others.
    for name in ["One", "Two", "Three", "Four", "Five"] {
        let shared = a.create_vault(name).unwrap();
        a.share_vault(&shared, "bob@example.org", Role::Write)
            .unwrap();
        sync(&mut b);
        save(&mut b, &shared, "example.org");
        sync(&mut b);
    }
    sync(&mut a);
    assert_eq!(a.passkeys().count(), 5);
    let home = a.home().unwrap();
    save(&mut a, &home, "example.net");
    let work = a.create_vault("Work").unwrap();
    let own = save(&mut a, &work, "example.org");
    assert_eq!(a.passkey(&id, "example.org"), Some(own));
    let own = save(&mut a, &home, "example.org");
    assert_eq!(a.passkey(&id, "example.org"), Some(own));
    assert_eq!(a.passkey(&id, "example.com"), None);
}

#[test]
fn a_full_account_can_still_save_passwords() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, kit) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    let id = add_login(&mut a, &home, "Mail", "one");
    let large = vec![7; STORAGE_LIMIT as usize - (1 << 20)];
    attach(&mut a, &home, &id, "large.bin", &large);
    sync(&mut a);
    set(&mut a, &home, &id, "password", "two");
    sync(&mut a);

    let more = attach(&mut a, &home, &id, "more.bin", &vec![8; 2 << 20]);
    let problems = a.sync().unwrap().problems;
    assert!(matches!(
        problems[..],
        [(vault, Error::Refused(ErrorCode::StorageFull))] if vault == home
    ));
    a.edit_item(&home, &id, |item| {
        item.remove(&Attachment::field_name(&more))
    })
    .unwrap();
    sync(&mut a);
    let b = sign_in(&server, "ada@example.org", &kit.secret_key);
    assert_eq!(text(&b, &home, &id, "password"), "two");
}

#[test]
fn devices_can_have_their_own_passwords() {
    let server = Server::new(RegistrationMode::Open);
    let kit = Kit::generate().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let client = Client::register_with(
        directory.path(),
        &server.url,
        "ada@example.org",
        PASSWORD,
        PasswordKind::Device,
        &kit,
        None,
    );
    let mut a = Device {
        client: client.unwrap(),
        directory,
    };
    let home = a.home().unwrap();
    let mail = add_login(&mut a, &home, "Mail", "one");
    sync(&mut a);
    // The password alone does not open the account.
    let elsewhere = tempfile::tempdir().unwrap();
    let result = Client::sign_in(
        elsewhere.path(),
        &server.url,
        "ada@example.org",
        PASSWORD,
        &kit.secret_key,
    );
    assert!(matches!(result, Err(Error::WrongPassword)));

    let add_device = |from: &mut Client, password: &str| {
        let request = pair(&server, from);
        assert!(request.needs_new_password());
        let directory = tempfile::tempdir().unwrap();
        assert!(matches!(
            request.sign_in(directory.path(), "short"),
            Err(Error::WeakPassword)
        ));
        let client = request.sign_in(directory.path(), password).unwrap();
        Device { client, directory }
    };
    let mut b = add_device(&mut a, NEW_PASSWORD);
    assert_eq!(text(&b, &home, &mail, "password"), "one");
    assert_eq!(b.password_kind(), PasswordKind::Device);

    // Sessions are renewed without asking.
    b.log_out().unwrap();
    sync(&mut b);
    b.change_device_password(NEW_PASSWORD, "another password 1234 xyz")
        .unwrap();
    let Device { directory, client } = b;
    drop(client);
    let path = directory.path();
    assert!(matches!(
        Client::unlock(path, NEW_PASSWORD),
        Err(Error::WrongPassword)
    ));
    let mut b = Client::unlock(path, "another password 1234 xyz").unwrap();
    assert!(matches!(
        b.reconnect(PASSWORD, None),
        Err(Error::WrongPassword)
    ));
    b.reconnect("another password 1234 xyz", None).unwrap();

    // Removing a device replaces the password that all of them know.
    let lost = add_device(&mut a, NEW_PASSWORD);
    sync(&mut a);
    let devices = lost.devices();
    let lost = devices.iter().find(|(_, own)| *own).unwrap().0;
    let new_kit = Kit::generate().unwrap();
    a.remove_devices(&[lost], PASSWORD, &new_kit).unwrap();
    assert!(matches!(
        b.sync(),
        Err(Error::Refused(ErrorCode::Unauthorized))
    ));
    let result = b.reconnect("another password 1234 xyz", None);
    assert!(matches!(result, Err(Error::KeysReplaced)));
    let c = add_device(&mut a, NEW_PASSWORD);
    assert_eq!(text(&c, &home, &mail, "password"), "one");
}

/// Forwards requests, and drops the answer to `path` as long as `drops` is set.
fn unreliable_connection(server: &Server, path: &'static str, drops: Arc<AtomicBool>) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let target = server.url.strip_prefix("http://").unwrap().to_owned();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let (mut client, target, drops) = (stream.unwrap(), target.clone(), drops.clone());
            std::thread::spawn(move || {
                let mut reader = BufReader::new(client.try_clone().unwrap());
                let (mut head, mut length) = (String::new(), 0);
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        return;
                    }
                    let lower = line.to_lowercase();
                    if let Some(value) = lower.strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap();
                    }
                    if line == "\r\n" {
                        break;
                    }
                    if !lower.starts_with("connection:") {
                        head += &line;
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                let mut upstream = std::net::TcpStream::connect(target).unwrap();
                let request = format!("{head}connection: close\r\n\r\n");
                upstream.write_all(request.as_bytes()).unwrap();
                upstream.write_all(&body).unwrap();
                let mut answer = Vec::new();
                upstream.read_to_end(&mut answer).unwrap();
                let is_dropped = head.lines().next().unwrap().contains(path);
                if !(is_dropped && drops.load(Ordering::SeqCst)) {
                    let _ = client.write_all(&answer);
                }
            });
        }
    });
    url
}

#[test]
fn lost_answers_do_not_lock_anyone_out() {
    let server = Server::new(RegistrationMode::Open);
    let drops = Arc::new(AtomicBool::new(false));
    let url = unreliable_connection(&server, "account/credentials/finish", drops.clone());
    let directory = TempDir::new().unwrap();
    let (email, kit) = ("ada@example.org", Kit::generate().unwrap());
    let mut client = Client::register(directory.path(), &url, email, PASSWORD, &kit, None).unwrap();
    let home = client.home().unwrap();
    add_login(&mut client, &home, "Mail", "one");
    client.sync().unwrap();

    // Nobody knows the new password of the account, except for this device.
    drops.store(true, Ordering::SeqCst);
    let kit = Kit::generate().unwrap();
    let result = client.change_password_kind(PASSWORD, PASSWORD, PasswordKind::Device, &kit);
    assert!(matches!(result, Err(Error::Network(_))));
    drops.store(false, Ordering::SeqCst);
    drop(client);
    let mut client = Client::unlock(directory.path(), PASSWORD).unwrap();
    assert!(client.sync().is_err());
    client.reconnect(PASSWORD, None).unwrap();
    assert_eq!(client.password_kind(), PasswordKind::Device);
    client.log_out().unwrap();
    client.sync().unwrap();
    assert_eq!(titles(&client, &home), ["Mail"]);

    drops.store(true, Ordering::SeqCst);
    let kit = Kit::generate().unwrap();
    let result = client.change_password(PASSWORD, NEW_PASSWORD, &kit);
    assert!(matches!(result, Err(Error::Network(_))));
    drops.store(false, Ordering::SeqCst);
    client.reconnect(PASSWORD, None).unwrap();
    assert_eq!(client.password_kind(), PasswordKind::Master);
    drop(client);
    let mut client = Client::unlock(directory.path(), NEW_PASSWORD).unwrap();
    client.sync().unwrap();
    assert_eq!(titles(&client, &home), ["Mail"]);
}

#[test]
fn users_can_change_what_their_password_opens() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, _) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    let mail = add_login(&mut a, &home, "Mail", "one");
    let kit = Kit::generate().unwrap();
    a.change_password_kind(PASSWORD, PASSWORD, PasswordKind::Device, &kit)
        .unwrap();
    a.log_out().unwrap();
    sync(&mut a);

    let kit = Kit::generate().unwrap();
    a.change_password(PASSWORD, PASSWORD, &kit).unwrap();
    assert_eq!(a.password_kind(), PasswordKind::Master);
    let d = sign_in(&server, "ada@example.org", &kit.secret_key);
    assert_eq!(text(&d, &home, &mail, "password"), "one");

    // With the recovery key it works in both ways.
    let directory = tempfile::tempdir().unwrap();
    let recovered = Client::recover_with(
        directory.path(),
        &server.url,
        "ada@example.org",
        &kit.recovery_key,
        NEW_PASSWORD,
        PasswordKind::Device,
        &Kit::generate().unwrap(),
    );
    assert_eq!(text(&recovered.unwrap(), &home, &mail, "password"), "one");
}

#[test]
fn logins_from_an_extension_are_taken_over() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, _) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    let mail = add_login(&mut a, &home, "Mail", "old");
    set(&mut a, &home, &mail, "username", "ada");
    let work = a.create_vault("Work").unwrap();
    sync(&mut a);
    let directory = a.directory.path().to_owned();
    let save = |password: &str, target| {
        let login = NewLogin {
            title: "Shop".into(),
            url: "https://shop.example.org".into(),
            user_name: "someone".into(),
            password: password.to_owned().into(),
        };
        let mut reader = Client::read(&directory, PASSWORD).unwrap();
        reader.save_login(login, target).unwrap();
        reader
    };

    // The app is open meanwhile and holds the lock.
    let reader = save("new", None);
    assert_eq!(titles(&reader, &home), ["Mail", "Shop"]);
    let reader = save("new", Some((work, None)));
    assert_eq!(titles(&reader, &work), ["Shop"]);
    for password in ["one", "two", "three", "old", "last"] {
        let reader = save(password, Some((home, Some(mail))));
        assert_eq!(text(&reader, &home, &mail, "password"), password);
        // They are taken over in the order they were saved.
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    assert_eq!(text(&a, &home, &mail, "password"), "old");

    sync(&mut a);
    let files = std::fs::read_dir(directory.join("pending")).unwrap();
    assert_eq!(files.count(), 0);
    assert_eq!(titles(&a, &home), ["Mail", "Shop"]);
    assert_eq!(titles(&a, &work), ["Shop"]);
    assert_eq!(text(&a, &home, &mail, "password"), "last");
    assert_eq!(text(&a, &home, &mail, "username"), "ada");
    assert_eq!(text(&a, &home, &mail, "title"), "Mail");
    let item = a.item(&home, &mail).unwrap();
    assert!(item.history("password").next().is_some());
}

#[test]
fn local_files_contain_no_plaintext() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, _) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    add_login(&mut a, &home, "Unmistakable title", "unmistakable password");
    sync(&mut a);

    let mut files = vec![server.database.clone()];
    files.push(server.database.with_extension("db-wal"));
    files.push(a.directory.path().join("account.json"));
    let blobs = std::fs::read_dir(a.directory.path().join("blobs")).unwrap();
    files.extend(blobs.map(|entry| entry.unwrap().path()));
    assert!(files.len() > 3);
    for file in files {
        let contents = String::from_utf8_lossy(&std::fs::read(&file).unwrap()).to_lowercase();
        assert!(!contents.contains("unmistakable"), "{}", file.display());
    }
}

// Organizations

fn organization(client: &Client) -> OrganizationInfo {
    let mut organizations = client.organizations();
    assert_eq!(organizations.len(), 1);
    organizations.remove(0)
}

fn own_id(client: &Client) -> Id {
    let own = client.fingerprint();
    let members = organization(client).members;
    let member = members.iter().find(|m| m.fingerprint == own);
    member.unwrap().user_id
}

/// Invites someone and gives them a role.
fn admit(owner: &mut Client, guest: &mut Client, role: OrgRole) {
    let id = organization(owner).id;
    let link = owner.invite(&id, "someone").unwrap();
    assert_eq!(guest.join_organization(&link, None).unwrap(), id);
    sync(owner);
    let request = organization(owner).requests.remove(0);
    assert_eq!(request.email, guest.email());
    owner.accept_request(&id, &request.invitation_id).unwrap();
    if role != OrgRole::Member {
        owner
            .set_organization_role(&id, &request.user_id, role)
            .unwrap();
    }
    sync(guest);
    assert_eq!(organization(guest).role, Some(role));
}

/// An organization with an owner, an admin and a member.
fn team(server: &Server) -> [Device; 3] {
    let (mut owner, _) = register(server, "ada@example.org");
    let (mut admin, _) = register(server, "ben@example.org");
    let (mut member, _) = register(server, "cleo@example.org");
    owner.create_organization("Example").unwrap();
    admit(&mut owner, &mut admin, OrgRole::Admin);
    admit(&mut owner, &mut member, OrgRole::Member);
    sync(&mut admin);
    [owner, admin, member]
}

#[test]
fn members_share_vaults_of_their_organization() {
    let server = Server::new(RegistrationMode::Open);
    let [mut owner, mut admin, mut member] = team(&server);
    let id = organization(&owner).id;
    assert_eq!(organization(&member).members.len(), 3);
    assert_eq!(member.vaults().len(), 1);

    let vault = admin.create_organization_vault(&id, "Servers").unwrap();
    let login = add_login(&mut admin, &vault, "Router", "x");
    admin
        .share_organization_vault(&vault, &own_id(&member), Role::Write)
        .unwrap();
    sync(&mut member);
    assert_eq!(titles(&member, &vault), ["Router"]);
    set(&mut member, &vault, &login, "password", "y");
    sync(&mut member);
    sync(&mut admin);
    assert_eq!(text(&admin, &vault, &login, "password"), "y");

    // What a role does not allow.
    let manage = admin.share_organization_vault(&vault, &own_id(&member), Role::Manage);
    assert!(matches!(manage, Err(Error::NotPermitted)));
    assert!(member.create_organization_vault(&id, "Mine").is_err());
    assert!(member.invite(&id, "").is_err());
    assert!(admin.rename_organization(&id, "Other").is_err());
    let promoted = admin.set_organization_role(&id, &own_id(&member), OrgRole::Admin);
    assert!(promoted.is_err());

    owner.rename_organization(&id, "Renamed").unwrap();
    owner.set_allow_export(&id, false).unwrap();
    sync(&mut member);
    sync(&mut admin);
    assert_eq!(organization(&member).name, "Renamed");
    assert!(!member.may_export(&vault));
    assert!(admin.may_export(&vault));
    assert_eq!(member.exportable_items().unwrap().1.len(), 1);
    assert!(admin.exportable_items().unwrap().1.is_empty());
    assert!(member.may_export(&member.home().unwrap()));

    // The organization is still there after a restart.
    let Device { directory, client } = member;
    drop(client);
    let mut client = Client::unlock(directory.path(), PASSWORD).unwrap();
    assert_eq!(organization(&client).name, "Renamed");
    set(&mut client, &vault, &login, "password", "z");
    sync(&mut client);

    client.leave_organization(&id).unwrap();
    assert!(client.organizations().is_empty());
    assert_eq!(client.vaults().len(), 1);
    // The admin takes over their last change and replaces the key.
    sync(&mut admin);
    assert_eq!(text(&admin, &vault, &login, "password"), "z");
    let members = |client: &Client| {
        let vaults = client.vaults();
        let vault = vaults.iter().find(|v| v.id == vault).unwrap().clone();
        vault.members.members.len()
    };
    assert_eq!(members(&admin), 1);
}

#[test]
fn invitations_work_for_one_person() {
    let server = Server::new(RegistrationMode::Open);
    let (mut owner, _) = register(&server, "ada@example.org");
    let (mut ben, kit) = register(&server, "ben@example.org");
    let (mut cleo, _) = register(&server, "cleo@example.org");
    let id = owner.create_organization("Example").unwrap();
    let link = owner.invite(&id, "Ben").unwrap();
    assert_eq!(organization(&owner).invitations[0].note, "Ben");

    let preview = ben.preview_invitation(&link).unwrap();
    assert_eq!((preview.name.as_str(), preview.members), ("Example", 1));
    // A wrong hash means that the server shows another organization.
    let mut parts: Vec<&str> = link.split('.').collect();
    parts[1] = parts[0].strip_prefix("vault-invite:").unwrap();
    assert!(ben.preview_invitation(&parts.join(".")).is_err());
    assert!(matches!(
        ben.preview_invitation("https://example.org/"),
        Err(Error::InvalidLink)
    ));
    let elsewhere = link.replace(&server.url, "https://example.org");
    assert!(matches!(
        ben.preview_invitation(&elsewhere),
        Err(Error::OtherServer)
    ));

    ben.join_organization(&link, None).unwrap();
    assert_eq!(ben.pending_organizations()[0].name, "Example");
    assert!(cleo.join_organization(&link, None).is_err());
    sync(&mut owner);
    let request = organization(&owner).requests.remove(0);
    assert_eq!(request.fingerprint, ben.fingerprint());
    owner.accept_request(&id, &request.invitation_id).unwrap();
    assert!(organization(&owner).requests.is_empty());
    assert!(cleo.join_organization(&link, None).is_err());

    // Other devices of the user join as well.
    sync(&mut ben);
    assert!(ben.pending_organizations().is_empty());
    let other = sign_in(&server, "ben@example.org", &kit.secret_key);
    assert_eq!(organization(&other).role, Some(OrgRole::Member));

    let link = owner.invite(&id, "Cleo").unwrap();
    let open = organization(&owner).invitations.remove(0);
    owner.cancel_invitation(&id, &open.invitation_id).unwrap();
    assert!(cleo.join_organization(&link, None).is_err());
}

#[test]
fn removed_people_lose_access() {
    let server = Server::new(RegistrationMode::Open);
    let [mut owner, mut admin, mut member] = team(&server);
    let id = organization(&owner).id;
    let vault = admin.create_organization_vault(&id, "Servers").unwrap();
    add_login(&mut admin, &vault, "Router", "x");
    for client in [&owner, &member] {
        let user = own_id(client);
        admin
            .share_organization_vault(&vault, &user, Role::Write)
            .unwrap();
    }
    sync(&mut member);
    sync(&mut owner);

    let user = own_id(&member);
    admin.remove_organization_member(&id, &user).unwrap();
    member.sync().unwrap();
    assert!(!organization(&member).available);
    let gone = member.vaults().into_iter().find(|v| v.id == vault);
    assert!(!gone.unwrap().available);
    let first = admin.vaults().into_iter().find(|v| v.id == vault).unwrap();
    assert_eq!(first.members.members.len(), 2);

    // Without the admin, nobody can confirm the vault but an owner.
    let user = own_id(&admin);
    owner.remove_organization_member(&id, &user).unwrap();
    let info = owner.organization_vaults(&id).unwrap().remove(0);
    assert_eq!((info.name.as_str(), info.managed), ("Servers", false));
    owner.take_over_vault(&id, &vault).unwrap();
    assert!(owner.organization_vaults(&id).unwrap()[0].managed);
    assert_eq!(titles(&owner, &vault), ["Router"]);
    add_login(&mut owner, &vault, "Switch", "x");
    sync(&mut owner);
    admin.sync().unwrap();
    assert!(!organization(&admin).available);
    assert_eq!(titles(&admin, &vault), ["Router"]);
}

#[test]
fn accounts_can_be_deleted() {
    let server = Server::new(RegistrationMode::Open);
    let [mut owner, mut admin, member] = team(&server);
    let id = organization(&owner).id;
    let Device { directory, client } = member;
    let mut member = client;
    introduce(&mut admin, &mut member);
    let servers = admin.create_organization_vault(&id, "Servers").unwrap();
    let work = admin.create_vault("Work").unwrap();
    let user = own_id(&member);
    admin
        .share_organization_vault(&servers, &user, Role::Write)
        .unwrap();
    admin
        .share_vault(&work, "cleo@example.org", Role::Write)
        .unwrap();
    let family = member.create_vault("Family").unwrap();
    add_login(&mut member, &family, "Router", "x");
    member
        .share_vault(&family, "ben@example.org", Role::Read)
        .unwrap();
    let settings = EmergencySettings {
        days: 7,
        vaults: vec![family],
    };
    member
        .set_emergency_access(&own_id(&admin), Some(settings))
        .unwrap();
    sync(&mut admin);
    let mut other = sign_in(&server, "cleo@example.org", &member.secret_key());

    // Nobody else could replace the keys of the organization.
    assert!(matches!(
        owner.delete_account(PASSWORD),
        Err(Error::OwnsOrganization)
    ));
    assert!(organization(&owner).available);
    assert!(matches!(
        member.delete_account("wrong password"),
        Err(Error::WrongPassword)
    ));
    assert_eq!(server.count("SELECT count(*) FROM users"), 3);

    let vaults = server.count("SELECT count(*) FROM vaults");
    member.delete_account(PASSWORD).unwrap();
    drop(member);
    assert!(!Client::exists(directory.path()).unwrap());
    assert_eq!(server.count("SELECT count(*) FROM users"), 2);
    // The home vault and the shared one.
    assert_eq!(server.count("SELECT count(*) FROM vaults"), vaults - 2);
    for table in ["emergency", "deleted_users"] {
        let left = server.count(&format!("SELECT count(*) FROM {table}"));
        assert_eq!(left, i64::from(table == "deleted_users"), "{table}");
    }
    for table in ["members", "grants", "org_members", "account_states"] {
        let query =
            format!("SELECT count(*) FROM {table} WHERE user_id IN (SELECT id FROM deleted_users)");
        assert_eq!(server.count(&query), 0, "{table}");
    }
    assert!(other.sync().is_err());
    assert!(matches!(
        other.reconnect(PASSWORD, None),
        Err(Error::WrongPassword)
    ));

    // The others notice, and keep what they had.
    admin.sync().unwrap();
    assert_eq!(organization(&admin).members.len(), 2);
    let find = |client: &Client, id: Hash| {
        let vaults = client.vaults();
        vaults.into_iter().find(|v| v.id == id).unwrap()
    };
    assert!(!find(&admin, family).available);
    assert_eq!(titles(&admin, &family), ["Router"]);
    assert_eq!(find(&admin, servers).members.members.len(), 1);
    assert_eq!(find(&admin, work).members.members.len(), 2);
    add_login(&mut admin, &work, "Mail", "x");
    admin.sync().unwrap();
    admin.remove_member(&work, &user).unwrap();
    assert_eq!(find(&admin, work).members.members.len(), 1);

    // Someone else may get the address, but not the trust in it.
    register(&server, "cleo@example.org");
    assert!(matches!(
        admin.share_vault(&work, "cleo@example.org", Role::Read),
        Err(Error::ChangedIdentity)
    ));
}

#[test]
fn people_who_come_back_have_lost_their_vaults() {
    let server = Server::new(RegistrationMode::Open);
    let [mut owner, mut admin, mut member] = team(&server);
    let id = organization(&owner).id;
    let user = own_id(&member);
    let mut vaults = Vec::new();
    for name in ["Servers", "Offices"] {
        let vault = admin.create_organization_vault(&id, name).unwrap();
        admin
            .share_organization_vault(&vault, &user, Role::Write)
            .unwrap();
        vaults.push(vault);
    }
    sync(&mut member);

    // The admin, who manages the vaults, is away meanwhile.
    owner.remove_organization_member(&id, &user).unwrap();
    member.sync().unwrap();
    admit(&mut owner, &mut member, OrgRole::Member);
    let members = |client: &Client, vault: &Hash| {
        let vaults = client.vaults();
        let vault = vaults.iter().find(|v| v.id == *vault).unwrap();
        vault.members.members.len()
    };
    // Sharing a vault again must not hide that.
    let own = own_id(&owner);
    admin
        .share_organization_vault(&vaults[1], &own, Role::Read)
        .unwrap();
    assert_eq!(members(&admin, &vaults[1]), 2);
    sync(&mut admin);
    assert_eq!(members(&admin, &vaults[0]), 1);
    add_login(&mut admin, &vaults[0], "Router", "x");
    sync(&mut admin);
    member.sync().unwrap();
    for vault in member.vaults().iter().filter(|v| vaults.contains(&v.id)) {
        assert!(!vault.available);
        assert!(titles(&member, &vault.id).is_empty());
    }
}

#[test]
fn keys_are_replaced_when_an_owner_leaves() {
    let server = Server::new(RegistrationMode::Open);
    let [mut ada, mut ben, mut cleo] = team(&server);
    let id = organization(&ada).id;
    for client in [&mut ben, &mut cleo] {
        let user = own_id(client);
        ada.set_organization_role(&id, &user, OrgRole::Owner)
            .unwrap();
        sync(client);
    }
    let vault = ben.create_organization_vault(&id, "Servers").unwrap();
    add_login(&mut ben, &vault, "Router", "x");
    sync(&mut ben);
    let epoch = |client: &Client| {
        let vaults = client.vaults();
        let vault = vaults.iter().find(|v| v.id == vault).unwrap().clone();
        vault.members.number
    };
    let before = epoch(&ben);

    // One of two remaining owners is not enough.
    let user = own_id(&ben);
    sync(&mut cleo);
    cleo.remove_organization_member(&id, &own_id(&ada)).unwrap();
    assert!(ada.sync().is_ok());
    assert!(!organization(&ada).available);
    sync(&mut ben);
    assert!(epoch(&ben) > before);
    sync(&mut cleo);

    // Both have the new keys.
    ben.rename_organization(&id, "From Ben").unwrap();
    cleo.rename_organization(&id, "From Cleo").unwrap();
    assert_eq!(cleo.organization_vaults(&id).unwrap()[0].name, "Servers");
    cleo.remove_organization_member(&id, &user).unwrap();
    cleo.take_over_vault(&id, &vault).unwrap();
    assert_eq!(titles(&cleo, &vault), ["Router"]);
    cleo.rename_organization(&id, "Alone").unwrap();
    assert!(cleo.leave_organization(&id).is_err());
    assert!(cleo.delete_organization(&id, "wrong password").is_err());
    cleo.delete_organization(&id, PASSWORD).unwrap();
    assert_eq!(cleo.vaults().len(), 1);
}

#[test]
fn organizations_survive_a_restored_server() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut owner, _) = register(&server, "ada@example.org");
    let (mut member, _) = register(&server, "ben@example.org");
    let backup = server.back_up();
    owner.create_organization("Example").unwrap();
    admit(&mut owner, &mut member, OrgRole::Member);
    let id = organization(&owner).id;
    let vault = owner.create_organization_vault(&id, "Servers").unwrap();
    add_login(&mut owner, &vault, "Router", "x");
    owner
        .share_organization_vault(&vault, &own_id(&member), Role::Read)
        .unwrap();
    sync(&mut member);

    server.restore(&backup);
    for client in [&mut owner, &mut member] {
        client.reconnect(PASSWORD, None).unwrap();
        client.sync().unwrap();
    }
    sync(&mut owner);
    sync(&mut member);
    assert!(organization(&member).available);
    let known = member.vaults().into_iter().find(|v| v.id == vault);
    assert!(known.unwrap().available);
    assert_eq!(titles(&member, &vault), ["Router"]);
    owner.rename_organization(&id, "Renamed").unwrap();
    sync(&mut member);
    assert_eq!(organization(&member).name, "Renamed");
}

#[test]
fn a_new_identity_needs_a_new_invitation() {
    let server = Server::new(RegistrationMode::Open);
    let [mut owner, mut admin, mut member] = team(&server);
    let id = organization(&owner).id;
    let vault = admin.create_organization_vault(&id, "Servers").unwrap();
    add_login(&mut admin, &vault, "Router", "x");
    admin
        .share_organization_vault(&vault, &own_id(&member), Role::Write)
        .unwrap();
    sync(&mut member);

    let kit = Kit::generate().unwrap();
    member
        .replace_identity(PASSWORD, NEW_PASSWORD, &kit)
        .unwrap();
    member.sync().unwrap();
    assert_eq!(organization(&member).role, None);

    // Invitations for new people do not replace members.
    let link = admin.invite(&id, "someone").unwrap();
    member.join_organization(&link, None).unwrap();
    sync(&mut admin);
    let info = organization(&admin);
    let known = info.members.iter().find(|m| m.has_new_identity).unwrap();
    let request = &info.requests[0];
    assert_eq!(request.replaces, Some(OrgRole::Member));
    assert!(!request.is_expected);
    assert!(matches!(
        admin.accept_request(&id, &request.invitation_id),
        Err(Error::OtherInvitation)
    ));
    admin
        .cancel_invitation(&id, &request.invitation_id)
        .unwrap();
    let first = info.members.iter().find(|m| m.role == OrgRole::Owner);
    assert!(admin.invite_again(&id, &first.unwrap().user_id).is_err());

    let link = admin.invite_again(&id, &known.user_id).unwrap();
    member.join_organization(&link, None).unwrap();
    sync(&mut admin);
    let request = organization(&admin).requests.remove(0);
    assert!(request.is_expected);
    admin.accept_request(&id, &request.invitation_id).unwrap();
    assert!(
        organization(&admin)
            .members
            .iter()
            .all(|m| !m.has_new_identity)
    );
    sync(&mut member);
    assert_eq!(organization(&member).role, Some(OrgRole::Member));
    let login = add_login(&mut member, &vault, "Switch", "x");
    sync(&mut member);
    sync(&mut admin);
    assert_eq!(text(&admin, &vault, &login, "title"), "Switch");
    sync(&mut owner);
}

// Identity providers

fn log_in(client: &mut Client, provider: &IdentityProvider, id: &Hash) -> Result<(), Error> {
    let login = client.start_organization_login(id)?;
    let token = login.finish(&provider.browse(login.url()))?;
    client.log_in_to_organization(id, token)
}

/// Whether the server keeps the client waiting for changes.
fn is_up_to_date(client: &Client) -> bool {
    let (sender, receiver) = std::sync::mpsc::channel();
    let watcher = client.watcher();
    std::thread::spawn(move || sender.send(watcher.wait()));
    let limit = std::time::Duration::from_secs(1);
    receiver.recv_timeout(limit).is_err()
}

fn sso(provider: &IdentityProvider) -> OrgSso {
    OrgSso {
        issuer: provider.issuer.clone(),
        client_id: "vault".into(),
        hours: 1,
        key_server: None,
    }
}

#[test]
fn members_log_in_at_their_identity_provider() {
    let provider = IdentityProvider::start();
    let server = Server::with_issuers(RegistrationMode::Open, vec![provider.issuer.clone()]);
    let [mut owner, mut admin, mut member] = team(&server);
    let id = organization(&owner).id;
    let vault = admin.create_organization_vault(&id, "Servers").unwrap();
    let login = add_login(&mut admin, &vault, "Router", "x");
    admin
        .share_organization_vault(&vault, &own_id(&member), Role::Write)
        .unwrap();
    sync(&mut member);

    assert!(admin.set_sso(&id, Some(sso(&provider))).is_err());
    let other = IdentityProvider::start();
    assert!(matches!(
        owner.set_sso(&id, Some(sso(&other))),
        Err(Error::Refused(ErrorCode::UnknownProvider))
    ));
    owner.set_sso(&id, Some(sso(&provider))).unwrap();
    // Owners are never locked out.
    assert!(!organization(&owner).login_required);
    owner.take_over_vault(&id, &vault).unwrap();
    set(&mut owner, &vault, &login, "password", "y");
    sync(&mut owner);

    // The others keep what they have, but get nothing new.
    sync(&mut member);
    assert!(organization(&member).login_required);
    assert!(member.vaults().iter().all(|v| v.available));
    assert_eq!(text(&member, &vault, &login, "password"), "x");
    set(&mut member, &vault, &login, "title", "New title");
    member.sync().unwrap();
    // They do not ask the server again and again.
    assert!(is_up_to_date(&member));

    provider.set_user("1", "cleo@example.org");
    log_in(&mut member, &provider, &id).unwrap();
    sync(&mut member);
    assert!(!organization(&member).login_required);
    assert_eq!(text(&member, &vault, &login, "password"), "y");
    sync(&mut owner);
    assert_eq!(text(&owner, &vault, &login, "title"), "New title");

    // One person cannot stand for two members.
    sync(&mut admin);
    assert!(admin.invite(&id, "someone").is_err());
    assert!(log_in(&mut admin, &provider, &id).is_err());
    provider.set_user("2", "ben@example.org");
    log_in(&mut admin, &provider, &id).unwrap();
    admin.invite(&id, "someone").unwrap();
    // Tokens name the account they are for.
    let started = member.start_organization_login(&id).unwrap();
    let callback = provider.browse(started.url());
    assert!(
        started
            .finish(&callback.replace("state=", "state=x"))
            .is_err()
    );
    let token = started.finish(&callback).unwrap();
    assert!(admin.log_in_to_organization(&id, token).is_err());

    // Providers that name themselves always have to do it.
    provider.announce_issuer();
    let started = member.start_organization_login(&id).unwrap();
    let callback = provider.browse(started.url());
    assert!(started.finish(&callback).is_err());
    let answer = |issuer: &str| started.finish(&format!("{callback}&iss={issuer}"));
    assert!(answer(&other.issuer).is_err());
    assert!(answer(&provider.issuer).is_ok());

    // Another duration is no reason to log in again.
    let shorter = OrgSso {
        hours: 2,
        ..sso(&provider)
    };
    owner.set_sso(&id, Some(shorter)).unwrap();
    sync(&mut admin);
    let emails = |client: &Client| {
        let members = organization(client).members.into_iter();
        members.filter(|m| m.email.is_some()).count()
    };
    assert!(!organization(&admin).login_required);
    assert_eq!(emails(&admin), 3);
    // Without a login, admins don't learn who is there.
    let database = rusqlite::Connection::open(&server.database).unwrap();
    database
        .execute("UPDATE org_logins SET valid_until = 0", [])
        .unwrap();
    sync(&mut admin);
    assert!(organization(&admin).login_required);
    assert_eq!(emails(&admin), 0);

    owner.set_sso(&id, None).unwrap();
    sync(&mut member);
    assert!(!organization(&member).login_required);
}

/// Runs the key server of an organization and returns its address.
fn key_server(provider: &IdentityProvider, runtime: &Runtime, directory: &TempDir) -> String {
    let key = vault_crypto::StorageKey::from_bytes([7; 32]);
    let path = directory.path().join("keys.db");
    let database = vault_key_server::open_database(&path, &key).unwrap();
    let config = vault_key_server::Config {
        issuer: provider.issuer.clone(),
        client_id: "vault".into(),
        behind_proxy: false,
    };
    let app = vault_key_server::App::new(database, key, config);
    let listener = runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0"));
    let listener = listener.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    runtime.spawn(vault_key_server::serve(app, listener));
    url
}

#[test]
fn a_login_is_enough_with_a_key_server() {
    let provider = IdentityProvider::start();
    let server = Server::with_issuers(
        RegistrationMode::Organizations,
        vec![provider.issuer.clone()],
    );
    let (runtime, keys) = (Runtime::new().unwrap(), TempDir::new().unwrap());
    let key_server = key_server(&provider, &runtime, &keys);
    let database = Database::open(&server.database).unwrap();
    let code = database.create_invite().unwrap();
    let kit = Kit::generate().unwrap();
    let register = |code: Option<&str>| {
        let directory = TempDir::new().unwrap();
        let email = "ada@example.org";
        let client = Client::register(directory.path(), &server.url, email, PASSWORD, &kit, code);
        client.map(|client| Device { directory, client })
    };
    assert!(matches!(
        register(None),
        Err(Error::Refused(ErrorCode::RegistrationClosed))
    ));
    let mut owner = register(Some(&code)).unwrap();
    let id = owner.create_organization("Example").unwrap();
    owner.set_sso(&id, Some(sso(&provider))).unwrap();
    let link = owner.invite(&id, "Bob").unwrap();
    assert!(matches!(
        ManagedSetup::start(&link),
        Err(Error::NoKeyServer)
    ));
    let settings = OrgSso {
        key_server: Some(key_server.clone()),
        ..sso(&provider)
    };
    owner.set_sso(&id, Some(settings)).unwrap();

    // The first device needs nothing but the link and a login.
    provider.set_user("bob", "bob@example.org");
    let set_up = || {
        let mut setup = ManagedSetup::start(&link).unwrap();
        assert_eq!(setup.organization(), "Example");
        let callback = provider.browse(setup.url());
        setup.finish(&callback).unwrap();
        setup
    };
    let mut setup = set_up();
    assert!(!setup.has_account());
    let email = setup.email().unwrap().to_owned();
    assert_eq!(email, "bob@example.org");
    let directory = TempDir::new().unwrap();
    let mut first = setup
        .open(directory.path(), &email, PASSWORD, None)
        .unwrap();
    assert!(first.is_managed());
    let login = first.start_invitation_login(&link).unwrap();
    let token = login.finish(&provider.browse(login.url())).unwrap();
    first.join_organization(&link, Some(token.clone())).unwrap();
    sync(&mut owner);
    let request = organization(&owner).requests.remove(0);
    owner.accept_request(&id, &request.invitation_id).unwrap();
    first.sync().unwrap();
    let home = first.home().unwrap();
    add_login(&mut first, &home, "Mail", "one");
    first.sync().unwrap();

    // Tokens for the other server are worthless here.
    let body = serde_json::json!({"id_token": token, "public_key": ""}).to_string();
    let http = Http::new(&key_server).unwrap();
    let answer = http.send("/api/v1/keys/open", None, Some(body.as_bytes()));
    assert_eq!(answer.unwrap().0, 401);
    // Others work once.
    let nonce = vault_crypto::key_server_nonce(&[]);
    let login = vault_sso::Provider::discover(&provider.issuer).unwrap();
    let login = login
        .log_in("vault", "digital.wltr.vault:/login", &nonce)
        .unwrap();
    let token = login.finish(&provider.browse(login.url())).unwrap();
    let body = serde_json::json!({"id_token": token, "public_key": ""}).to_string();
    let send = || http.send("/api/v1/keys/open", None, Some(body.as_bytes()));
    assert_eq!(send().unwrap().0, 400);
    assert_eq!(send().unwrap().0, 401);
    // Nobody can read the keys in the database.
    let stored = std::fs::read(keys.path().join("keys.db")).unwrap();
    let log = std::fs::read(keys.path().join("keys.db-wal")).unwrap_or_default();
    assert!(![stored, log].concat().windows(8).any(|w| w == b"password"));

    // Later devices work in the same way, also with the used invitation.
    let mut setup = set_up();
    assert!(setup.has_account());
    let second_directory = TempDir::new().unwrap();
    let mut second = setup
        .open(second_directory.path(), "", NEW_PASSWORD, None)
        .unwrap();
    assert_eq!(titles(&second, &home), ["Mail"]);
    assert!(second.is_managed());

    // The key server has to get new keys first.
    let devices = second.devices();
    let lost = devices.iter().find(|(_, own)| !own).unwrap().0;
    let kit = Kit::generate().unwrap();
    assert!(matches!(
        second.remove_devices(&[lost], NEW_PASSWORD, &kit),
        Err(Error::KeyServerLogin)
    ));
    provider.set_user("eve", "eve@example.org");
    let login = second.start_key_login().unwrap();
    let callback = provider.browse(login.url());
    assert!(matches!(
        second.finish_key_login(&login, &callback),
        Err(Error::ChangedIdentity)
    ));
    provider.set_user("bob", "bob@example.org");
    let login = second.start_key_login().unwrap();
    let callback = provider.browse(login.url());
    second.finish_key_login(&login, &callback).unwrap();
    second.remove_devices(&[lost], NEW_PASSWORD, &kit).unwrap();
    assert!(first.sync().is_err());
    let third_directory = TempDir::new().unwrap();
    let mut third = set_up()
        .open(third_directory.path(), "", PASSWORD, None)
        .unwrap();
    assert_eq!(titles(&third, &home), ["Mail"]);

    // With a master password, the organization has no access anymore.
    let kit = Kit::generate().unwrap();
    third.change_password(PASSWORD, PASSWORD, &kit).unwrap();
    assert!(!third.is_managed());
    let directory = TempDir::new().unwrap();
    assert!(matches!(
        set_up().open(directory.path(), "", PASSWORD, None),
        Err(Error::KeysReplaced)
    ));
}

#[test]
fn new_devices_of_managed_accounts_notice_an_old_state() {
    let provider = IdentityProvider::start();
    let mut server = Server::with_issuers(RegistrationMode::Open, vec![provider.issuer.clone()]);
    let (runtime, keys) = (Runtime::new().unwrap(), TempDir::new().unwrap());
    let key_server = key_server(&provider, &runtime, &keys);
    let (mut owner, _) = register(&server, "ada@example.org");
    let id = owner.create_organization("Example").unwrap();
    let settings = OrgSso {
        key_server: Some(key_server),
        ..sso(&provider)
    };
    owner.set_sso(&id, Some(settings)).unwrap();
    let link = owner.invite(&id, "Bob").unwrap();
    provider.set_user("bob", "bob@example.org");
    let set_up = |directory: &TempDir| {
        let mut setup = ManagedSetup::start(&link).unwrap();
        setup.finish(&provider.browse(setup.url())).unwrap();
        setup.open(directory.path(), "bob@example.org", PASSWORD, None)
    };
    let directories = [(); 4].map(|()| TempDir::new().unwrap());
    set_up(&directories[0]).unwrap().sync().unwrap();
    let mut second = set_up(&directories[1]).unwrap();

    let backup = server.back_up();
    let lost = second.devices().iter().find(|(_, own)| !own).unwrap().0;
    let login = second.start_key_login().unwrap();
    let callback = provider.browse(login.url());
    second.finish_key_login(&login, &callback).unwrap();
    let kit = Kit::generate().unwrap();
    second.remove_devices(&[lost], PASSWORD, &kit).unwrap();
    set_up(&directories[2]).unwrap();

    // The server goes back to the time before the device was removed, and acts
    // as if nothing had happened.
    server.restore(&backup);
    let database = rusqlite::Connection::open(&server.database).unwrap();
    database
        .execute("UPDATE users SET status = 'active'", [])
        .unwrap();
    assert!(matches!(set_up(&directories[3]), Err(Error::KeysReplaced)));
}

#[test]
fn managed_accounts_can_be_deleted_and_created_again() {
    let provider = IdentityProvider::start();
    let server = Server::with_issuers(RegistrationMode::Open, vec![provider.issuer.clone()]);
    let (runtime, keys) = (Runtime::new().unwrap(), TempDir::new().unwrap());
    let key_server = key_server(&provider, &runtime, &keys);
    let (mut owner, _) = register(&server, "ada@example.org");
    let id = owner.create_organization("Example").unwrap();
    let settings = OrgSso {
        key_server: Some(key_server),
        ..sso(&provider)
    };
    owner.set_sso(&id, Some(settings)).unwrap();
    let link = owner.invite(&id, "Bob").unwrap();
    provider.set_user("bob", "bob@example.org");
    let set_up = |directory: &TempDir| {
        let mut setup = ManagedSetup::start(&link).unwrap();
        setup.finish(&provider.browse(setup.url())).unwrap();
        assert!(!setup.has_account());
        setup
            .open(directory.path(), "bob@example.org", PASSWORD, None)
            .unwrap()
    };
    let directory = TempDir::new().unwrap();
    let mut client = set_up(&directory);
    let fingerprint = client.fingerprint();
    assert!(matches!(
        client.delete_account(PASSWORD),
        Err(Error::KeyServerLogin)
    ));
    let login = client.start_key_login().unwrap();
    let callback = provider.browse(login.url());
    client.finish_key_login(&login, &callback).unwrap();
    client.delete_account(PASSWORD).unwrap();
    drop(client);
    assert_ne!(set_up(&directory).fingerprint(), fingerprint);
}

#[test]
fn admins_see_who_wants_to_join() {
    let provider = IdentityProvider::start();
    let server = Server::with_issuers(RegistrationMode::Open, vec![provider.issuer.clone()]);
    let (mut owner, _) = register(&server, "ada@example.org");
    let (mut member, _) = register(&server, "private-address@example.com");
    let id = owner.create_organization("Example").unwrap();
    owner.set_sso(&id, Some(sso(&provider))).unwrap();
    let link = owner.invite(&id, "Cleo").unwrap();
    let preview = member.preview_invitation(&link).unwrap();
    assert_eq!(preview.sso, Some(sso(&provider)));
    assert!(member.join_organization(&link, None).is_err());

    // The server cannot check this. The admin does.
    member
        .join_organization(&link, Some("invalid".into()))
        .unwrap();
    sync(&mut owner);
    let request = organization(&owner).requests.remove(0);
    assert_eq!(request.login, None);
    assert!(matches!(
        owner.accept_request(&id, &request.invitation_id),
        Err(Error::MissingLogin)
    ));

    provider.set_user("1", "cleo@example.org");
    let login = member.start_invitation_login(&link).unwrap();
    let token = login.finish(&provider.browse(login.url())).unwrap();
    member.join_organization(&link, Some(token)).unwrap();
    sync(&mut owner);
    let request = organization(&owner).requests.remove(0);
    assert_eq!(request.login.as_deref(), Some("cleo@example.org"));
    owner.accept_request(&id, &request.invitation_id).unwrap();
    sync(&mut member);
    assert!(organization(&member).login_required);
    log_in(&mut member, &provider, &id).unwrap();
    assert!(!organization(&member).login_required);
}

#[test]
fn a_service_adds_people_after_their_login() {
    let provider = IdentityProvider::start();
    let server = Server::with_issuers(RegistrationMode::Open, vec![provider.issuer.clone()]);
    let [mut owner, mut admin, mut member] = team(&server);
    let (mut service, _) = register(&server, "service@example.org");
    let (mut dan, _) = register(&server, "dan@example.org");
    let (mut eve, _) = register(&server, "eve@example.org");
    let id = organization(&owner).id;
    owner.set_sso(&id, Some(sso(&provider))).unwrap();

    let link = owner.invite(&id, "Service").unwrap();
    service.join_as_service(&link).unwrap();
    sync(&mut owner);
    let request = organization(&owner).requests.remove(0);
    owner.accept_service(&id, &request.invitation_id).unwrap();
    sync(&mut service);
    assert_eq!(organization(&service).role, Some(OrgRole::Confirmer));
    assert!(!organization(&service).login_required);
    assert!(service.invite(&id, "someone").is_err());
    assert!(owner.open_invitation(&id).is_err());
    let vault = owner.create_organization_vault(&id, "Servers").unwrap();
    let share = owner.share_organization_vault(&vault, &own_id(&service), Role::Read);
    assert!(share.is_err());

    // Many people can use the same link, but not without a login.
    let link = service.open_invitation(&id).unwrap();
    assert_eq!(service.open_invitation(&id).unwrap(), link);
    assert!(service.confirm_requests(&id).unwrap().is_empty());
    let join = |client: &mut Client, subject: &str, address: &str| {
        provider.set_user(subject, address);
        let login = client.start_invitation_login(&link).unwrap();
        let token = login.finish(&provider.browse(login.url())).unwrap();
        client.join_organization(&link, Some(token)).map(drop)
    };
    join(&mut dan, "4", "dan@example.org").unwrap();
    assert!(join(&mut member, "5", "cleo@example.org").is_err());
    assert!(eve.join_organization(&link, None).is_err());
    eve.join_organization(&link, Some("invalid".into()))
        .unwrap();
    assert_eq!(service.confirm_requests(&id).unwrap(), ["dan@example.org"]);
    sync(&mut dan);
    assert_eq!(organization(&dan).role, Some(OrgRole::Member));
    log_in(&mut dan, &provider, &id).unwrap();
    assert!(eve.sync().is_ok());
    assert!(eve.organizations().is_empty());
    assert!(organization(&service).requests.is_empty());
    join(&mut eve, "5", "eve@example.org").unwrap();
    assert_eq!(service.confirm_requests(&id).unwrap(), ["eve@example.org"]);

    // It cannot remove anyone, and only owners can end it.
    let user = own_id(&service);
    let target = own_id(&dan);
    assert!(service.remove_organization_member(&id, &target).is_err());
    provider.set_user("2", "ben@example.org");
    sync(&mut admin);
    log_in(&mut admin, &provider, &id).unwrap();
    assert!(admin.remove_organization_member(&id, &user).is_err());
    owner.remove_organization_member(&id, &user).unwrap();
    assert!(service.confirm_requests(&id).is_err());
    let (mut fay, _) = register(&server, "fay@example.org");
    assert!(fay.preview_invitation(&link).is_err());
    assert!(fay.join_organization(&link, Some("x".into())).is_err());
}

#[test]
fn identity_providers_can_end_access() {
    let provider = IdentityProvider::start();
    let server = Server::with_issuers(RegistrationMode::Open, vec![provider.issuer.clone()]);
    let [mut owner, mut admin, mut member] = team(&server);
    let id = organization(&owner).id;
    let vault = admin.create_organization_vault(&id, "Servers").unwrap();
    admin
        .share_organization_vault(&vault, &own_id(&member), Role::Write)
        .unwrap();
    owner.set_sso(&id, Some(sso(&provider))).unwrap();
    provider.set_user("1", "cleo@example.org");
    sync(&mut member);
    log_in(&mut member, &provider, &id).unwrap();
    sync(&mut member);

    assert!(admin.set_provisioning(&id, true).is_err());
    let token = owner.set_provisioning(&id, true).unwrap().unwrap();
    let scim = |method: &str, path: &str, body: &str| {
        identity_provider::send(
            &server.url,
            method,
            &format!("/scim/v2/{path}"),
            &token,
            body,
        )
    };
    let (status, created) = scim("POST", "Users", r#"{"userName": "Cleo@example.org"}"#);
    assert_eq!((status, created["active"].as_bool()), (201, Some(true)));
    assert_eq!(
        scim("POST", "Users", r#"{"userName": "cleo@example.org"}"#).0,
        409
    );
    assert_eq!(
        scim("POST", "Users", r#"{"userName": "dan@example.org"}"#).0,
        201
    );
    let found = scim(
        "GET",
        "Users?filter=userName%20eq%20%22CLEO@example.org%22",
        "",
    )
    .1;
    assert_eq!(found["totalResults"], 1);
    assert_eq!(found["Resources"][0]["id"], created["id"]);
    assert_eq!(scim("GET", "Users", "").1["totalResults"], 2);
    assert_eq!(scim("GET", "Users?filter=title%20eq%20%22x%22", "").0, 400);
    let wrong = identity_provider::send(&server.url, "GET", "/scim/v2/Users", "wrong", "");
    assert_eq!(wrong.0, 401);
    sync(&mut owner);
    assert_eq!(organization(&owner).expected, ["dan@example.org"]);

    let path = format!("Users/{}", created["id"].as_str().unwrap());
    let change = r#"{"Operations": [{"op": "Replace", "path": "active", "value": "False"}]}"#;
    let (status, changed) = scim("PATCH", &path, change);
    assert_eq!((status, changed["active"].as_bool()), (200, Some(false)));
    member.sync().unwrap();
    assert!(!organization(&member).available);
    assert!(log_in(&mut member, &provider, &id).is_err());
    sync(&mut owner);
    let members = organization(&owner).members;
    let ended = members.iter().find(|m| m.deactivated).unwrap();
    assert_eq!(ended.user_id, own_id(&member));

    // Back again, and gone for good.
    let change = r#"{"Operations": [{"op": "replace", "value": {"active": true}}]}"#;
    assert_eq!(scim("PATCH", &path, change).0, 200);
    sync(&mut member);
    assert!(organization(&member).available);
    assert_eq!(scim("DELETE", &path, "").0, 204);
    member.sync().unwrap();
    assert!(!organization(&member).available);
    let user = own_id(&member);
    owner.remove_organization_member(&id, &user).unwrap();

    assert_eq!(owner.set_provisioning(&id, false).unwrap(), None);
    assert_eq!(scim("GET", "Users", "").0, 401);
    assert!(organization(&owner).expected.is_empty());
}

// Servers that attack their clients

/// A history of a vault that the server has made up. It names a key of the
/// server as the owner and is newer than the real one.
fn forged_vault(
    vault: &Hash,
    victim: &Member,
    bundle: &KeyBundle,
) -> (api::Bytes, api::VaultState) {
    let (server, key) = (Identity::generate().unwrap(), VaultKey::generate().unwrap());
    let mut members = vec![
        Member {
            user_id: [9; 16],
            fingerprint: server.fingerprint(),
            role: Role::Owner,
        },
        Member {
            role: Role::Write,
            ..victim.clone()
        },
    ];
    members.sort_by_key(|m| m.user_id);
    let list = MemberList {
        vault_id: *vault,
        number: 0,
        previous: None,
        members,
        organization: None,
    };
    let (item_list, items_root) = ItemList::default().seal(&key, vault, 1).unwrap();
    let manifest = Manifest {
        vault_id: *vault,
        seq: 1,
        key_epoch: 2,
        parents: Vec::new(),
        items_root,
        list_number: 0,
        list_hash: list.hash(),
    };
    let share = Share::create(&server, bundle, vault, 2, Role::Write, &key).unwrap();
    let state = api::VaultState {
        genesis: api::Bytes::default(),
        lists: Vec::new(),
        manifest: server
            .sign(Kind::Manifest, manifest.encode())
            .encode()
            .into(),
        headers: Vec::new(),
        item_list: item_list.into(),
        grants: vec![api::Grant {
            user_id: victim.user_id.into(),
            key_epoch: 2,
            kind: api::GrantKind::Share,
            data: share.encode().into(),
        }],
    };
    let list = server.sign(Kind::MemberList, list.encode());
    (list.encode().into(), state)
}

#[test]
fn servers_cannot_plant_a_member_list() {
    let server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let (mut a, kit) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    add_login(&mut a, &home, "Mail", "secret");
    sync(&mut a);

    let victim = a.vaults()[0].members.members[0].clone();
    let found = Arc::new(std::sync::Mutex::new(None));
    let shared = found.clone();
    hostile.change_answers(move |name, answer| {
        if name == "account/get" {
            let account: api::Account = serde_json::from_value(answer.clone()).unwrap();
            let bundle = Signed::decode(&account.credentials.key_bundle.0).unwrap();
            let (user_id, signer) = (victim.user_id, victim.fingerprint);
            let bundle = KeyBundle::verify(&bundle, &user_id, &signer, 1).unwrap();
            *shared.lock().unwrap() = Some(forged_vault(&home, &victim, &bundle));
        }
        if name == "vault/pull" {
            let forged = shared.lock().unwrap();
            let list = serde_json::to_value(&forged.as_ref().unwrap().0).unwrap();
            answer["lists"].as_array_mut().unwrap().push(list);
        }
    });
    let directory = TempDir::new().unwrap();
    let email = "ada@example.org";
    let client = Client::sign_in(
        directory.path(),
        &hostile.url,
        email,
        PASSWORD,
        &kit.secret_key,
    );
    assert!(client.unwrap().vaults().is_empty());

    // After a restart, the server shows the history that goes with the list.
    let pushed = Arc::new(AtomicBool::new(false));
    let was_pushed = pushed.clone();
    let (_, forged) = found.lock().unwrap().take().unwrap();
    hostile.handle(move |name, request, forward| {
        if name == "vault/push" {
            was_pushed.store(true, Ordering::SeqCst);
        }
        let mut answer = forward(request);
        if name == "vault/pull" {
            let genesis = answer["genesis"].take();
            answer = serde_json::to_value(&forged).unwrap();
            answer["genesis"] = genesis;
        }
        answer
    });
    let mut client = Client::unlock(directory.path(), PASSWORD).unwrap();
    assert!(!client.sync().unwrap().problems.is_empty());
    assert!(!pushed.load(Ordering::SeqCst));

    // Nothing is left of it with an honest server.
    hostile.behave();
    sync(&mut client);
    assert_eq!(titles(&client, &home), ["Mail"]);
}

#[test]
fn servers_cannot_bring_back_old_states_of_an_organization() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    server.url = hostile.url.clone();
    let [mut owner, mut second, _member] = team(&server);
    let id = organization(&owner).id;
    let lost = own_id(&second);
    owner
        .set_organization_role(&id, &lost, OrgRole::Owner)
        .unwrap();
    sync(&mut second);
    let states = Arc::new(std::sync::Mutex::new(serde_json::Value::Null));
    let known = states.clone();
    hostile.handle(move |name, request, forward| {
        if name == "organization/get" {
            request["known"] = 0.into();
            let answer = forward(request);
            *known.lock().unwrap() = answer["states"].clone();
            return answer;
        }
        forward(request)
    });
    second.rename_organization(&id, "Known to both").unwrap();
    sync(&mut owner);
    let old = states.lock().unwrap().as_array().unwrap().last().cloned();
    hostile.behave();

    owner.remove_organization_member(&id, &lost).unwrap();
    owner.rename_organization(&id, "Newest").unwrap();
    let newest = organization(&owner);
    assert!(newest.members.iter().all(|m| m.user_id != lost));
    let old = serde_json::Value::from(vec![old.unwrap()]);
    hostile.change_answers(move |name, answer| {
        if name == "organization/get" {
            answer["states"] = old.clone();
        }
    });
    owner.sync().unwrap();
    let Device { directory, client } = owner;
    drop(client);
    let mut owner = Client::unlock(directory.path(), PASSWORD).unwrap();
    assert_eq!(organization(&owner).name, "Newest");
    assert_eq!(organization(&owner).members, newest.members);

    hostile.behave();
    sync(&mut owner);
    owner.rename_organization(&id, "Even newer").unwrap();
}

#[test]
fn servers_cannot_exchange_the_names_of_contacts() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    server.url = hostile.url.clone();
    let [mut owner, admin, member] = team(&server);
    let person = owner.find_person(admin.email()).unwrap();
    assert_eq!(person.fingerprint, admin.fingerprint());
    owner.add_contact(&person).unwrap();
    let email = person.email.clone();
    let other = member.email().to_owned();
    hostile.change_answers(move |name, answer| {
        if name != "organization/get" {
            return;
        }
        for user in answer["users"].as_array_mut().unwrap() {
            if user["email"] == email.as_str() {
                user["email"] = other.as_str().into();
            } else if user["email"] == other.as_str() {
                user["email"] = email.as_str().into();
            }
        }
    });
    let id = organization(&owner).id;
    owner.rename_organization(&id, "Changed").unwrap();
    sync(&mut owner);
    let members = organization(&owner).members;
    let find = |client: &Client| {
        let id = own_id(client);
        members.iter().find(|m| m.user_id == id).unwrap()
    };
    assert_eq!(find(&admin).email.as_ref(), Some(&person.email));
    assert!(find(&admin).is_contact);
    assert_eq!(find(&member).email, None);
    assert!(!find(&member).is_contact);
}

#[test]
fn recovery_needs_a_key_from_a_member() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    server.url = hostile.url.clone();
    let [mut owner, mut admin, _member] = team(&server);
    let id = organization(&owner).id;
    let vault = admin.create_organization_vault(&id, "Servers").unwrap();
    add_login(&mut admin, &vault, "Router", "x");
    sync(&mut admin);

    // The right key, but signed by someone who was never in the vault.
    let stranger = Identity::generate().unwrap();
    hostile.change_answers(move |name, answer| {
        if name != "organization/vaults" {
            return;
        }
        for vault in answer["vaults"].as_array_mut().unwrap() {
            let signed: api::Bytes = serde_json::from_value(vault["recovery"].take()).unwrap();
            let signed = Signed::decode(&signed.0).unwrap();
            let (payload, _) = signed.verify(Kind::OrgRecovery).unwrap();
            let signed = stranger.sign(Kind::OrgRecovery, payload.to_vec());
            let signed: api::Bytes = signed.encode().into();
            vault["recovery"] = serde_json::to_value(signed).unwrap();
        }
    });
    assert_eq!(owner.organization_vaults(&id).unwrap()[0].name, "");
    assert!(owner.take_over_vault(&id, &vault).is_err());

    // Members who have left since then are fine.
    hostile.behave();
    let user = own_id(&admin);
    owner.remove_organization_member(&id, &user).unwrap();
    assert_eq!(owner.organization_vaults(&id).unwrap()[0].name, "Servers");
    owner.take_over_vault(&id, &vault).unwrap();
    assert_eq!(titles(&owner, &vault), ["Router"]);
}

#[test]
fn an_invited_person_cannot_take_the_place_of_an_owner() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    server.url = hostile.url.clone();
    let (mut ada, _) = register(&server, "ada@example.org");
    let (mut ben, _) = register(&server, "ben@example.org");
    let (mut eve, _) = register(&server, "eve@example.org");
    let id = ada.create_organization("Example").unwrap();
    admit(&mut ada, &mut ben, OrgRole::Owner);
    let target = own_id(&ben);

    // Eve gets an ordinary invitation and controls the server. She asks with
    // the id of an owner and a key of her own.
    let link = ada.invite(&id, "Eve").unwrap();
    eve.join_organization(&link, None).unwrap();
    let parts: Vec<&str> = link.split(['.', '@']).collect();
    let invitation_id: api::Id = parts[2].parse().unwrap();
    let secret: api::Hash = parts[3].parse().unwrap();
    let identity = Identity::generate().unwrap();
    let request = vault_crypto::JoinRequest {
        org_id: id,
        invitation_id: invitation_id.0,
        user_id: target,
        fingerprint: identity.fingerprint(),
    };
    let code: api::Hash = request.code(&secret.0).unwrap().into();
    let bundle: api::Bytes = identity.key_bundle(&target, 1).unwrap().encode().into();
    hostile.change_answers(move |name, answer| {
        if name != "organization/get" {
            return;
        }
        for invitation in answer["invitations"].as_array_mut().unwrap() {
            let request = &mut invitation["request"];
            if !request.is_null() {
                request["code"] = serde_json::to_value(code).unwrap();
                request["user"]["user_id"] = serde_json::to_value(api::Id::from(target)).unwrap();
                request["user"]["key_bundle"] = serde_json::to_value(&bundle).unwrap();
            }
        }
    });
    sync(&mut ada);
    let found = organization(&ada).requests.remove(0);
    assert_eq!(found.email, "eve@example.org");
    assert_eq!(found.replaces, Some(OrgRole::Owner));
    assert!(ada.accept_request(&id, &found.invitation_id).is_err());
    assert!(ada.accept_service(&id, &found.invitation_id).is_err());
    let members = organization(&ada).members;
    let owner = members.iter().find(|m| m.user_id == target).unwrap();
    assert_eq!(owner.fingerprint, ben.fingerprint());
}

// Clients that do not follow the rules

#[test]
fn passwords_can_only_be_tested_by_logging_in() {
    let server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let (_ada, _) = register(&server, "ada@example.org");
    let key = Kit::generate().unwrap().recovery_key;
    let (_, request) = Login::start(Credential::Recovery(key)).unwrap();
    // Both requests start with the same element, and so do the answers if the
    // server uses the same key for them.
    let element = |bytes: &[u8]| -> [u8; 32] { *bytes.first_chunk().unwrap() };
    let log_in = |email: &str| {
        let call = api::LoginStart {
            email: email.into(),
            slot: api::Slot::Password,
            request: request.clone().into(),
        };
        let answer = hostile.call(&call).unwrap();
        (answer.user_id, element(&answer.response.0))
    };
    let start = |user_id: api::Id| {
        let blinded: api::Bytes = element(&request).to_vec().into();
        let call = api::RegisterStart {
            user_id,
            password_request: blinded.clone(),
            recovery_request: blinded,
        };
        element(&hostile.call(&call).unwrap().password_response.0)
    };
    let (user_id, expected) = log_in("ada@example.org");
    assert_ne!(start(user_id), expected);
    assert_eq!(start(user_id), start(user_id));
    let (unknown, expected) = log_in("eve@example.org");
    assert_eq!(start(unknown), expected);

    // Neither does the call for restored servers tell them apart.
    for user_id in [user_id, unknown] {
        let result = hostile.call(&api::ReconcileStart { user_id });
        assert_eq!(result.err(), Some(ErrorCode::Forbidden));
    }
}

#[test]
fn devices_cannot_stay_hidden() {
    let server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let (_ada, kit) = register(&server, "ada@example.org");
    let input = PasswordInput::new(&kit.secret_key, PASSWORD).unwrap();
    let (login, request) = Login::start(Credential::Password(input)).unwrap();
    let started = hostile
        .call(&api::LoginStart {
            email: "ada@example.org".into(),
            slot: api::Slot::Password,
            request: request.into(),
        })
        .unwrap();
    let result = login.finish(&started.response.0, Level::CURRENT).unwrap();
    hostile
        .call(&api::LoginFinish {
            login_id: started.login_id,
            finalization: result.finalization.into(),
            device_id: [7; 16].into(),
        })
        .unwrap();
    // Only the one that the user can see stays logged in.
    let lasting = "SELECT count(*) FROM sessions WHERE expires_at > unixepoch() + 86400";
    assert_eq!(server.count("SELECT count(*) FROM sessions"), 2);
    assert_eq!(server.count(lasting), 1);
    let _second = sign_in(&server, "ada@example.org", &kit.secret_key);
    assert_eq!(server.count(lasting), 2);
}

#[test]
fn restored_servers_forget_requests_for_emergency_access() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut a, _) = register(&server, "ada@example.org");
    let (mut b, _) = register(&server, "bob@example.org");
    introduce(&mut a, &mut b);
    let ada = b.find_person("ada@example.org").unwrap().user_id;
    let bob = a.find_person("bob@example.org").unwrap().user_id;
    let settings = EmergencySettings {
        days: 0,
        vaults: vec![a.home().unwrap()],
    };
    a.set_emergency_access(&bob, Some(settings)).unwrap();
    sync(&mut b);
    b.request_emergency_access(&ada).unwrap();
    let backup = server.back_up();
    a.refuse_emergency_access(&bob).unwrap();

    server.restore(&backup);
    b.reconnect(PASSWORD, None).unwrap();
    sync(&mut b);
    assert!(matches!(
        b.use_emergency_access(&ada),
        Err(Error::Refused(ErrorCode::NotFound))
    ));
    b.request_emergency_access(&ada).unwrap();
    b.use_emergency_access(&ada).unwrap();
}

#[test]
fn people_who_only_read_cannot_keep_blobs() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut a, _) = register(&server, "ada@example.org");
    let hostile = HostileServer::start(&server.url);
    server.url = hostile.url.clone();
    let (mut b, _) = register(&server, "bob@example.org");
    introduce(&mut a, &mut b);
    let family = a.create_vault("Family").unwrap();
    add_login(&mut a, &family, "Router", "x");
    a.share_vault(&family, "bob@example.org", Role::Read)
        .unwrap();
    sync(&mut a);
    sync(&mut b);

    let vault_id: api::Hash = family.into();
    let pull = api::Pull {
        vault_id,
        known: None,
        list_number: 0,
    };
    let current = hostile.call(&pull).unwrap();
    let own = current.grants[0].clone();
    let push = |blobs, grants| api::PushVault {
        vault_id,
        push: api::Push {
            manifest: current.manifest.clone(),
            headers: Vec::new(),
            lists: Vec::new(),
            item_list: current.item_list.clone(),
            blobs,
            released: Vec::new(),
            grants,
            recovery: None,
        },
    };
    let blob = vec![7; 1000];
    let hash = vault_crypto::blob_hash(&blob);
    let upload = api::UploadBlobs {
        vault_id,
        blobs: vec![blob.into()],
    };
    hostile.call(&upload).unwrap();
    hostile.call(&push(vec![hash.into()], Vec::new())).unwrap();
    let kept = "SELECT count(*) FROM blobs WHERE length(data) = 1000 AND released_at IS NULL";
    assert_eq!(server.count(kept), 0);

    // Grants for epochs that do not exist would never be deleted.
    let grants = server.count("SELECT count(*) FROM grants");
    let other = api::Grant {
        key_epoch: own.key_epoch + 1,
        ..own.clone()
    };
    hostile.call(&push(Vec::new(), vec![other])).unwrap();
    assert_eq!(server.count("SELECT count(*) FROM grants"), grants);
    let large = api::Grant {
        data: vec![0; 10_000].into(),
        ..own
    };
    let result = hostile.call(&push(Vec::new(), vec![large]));
    assert_eq!(result.err(), Some(ErrorCode::Invalid));
}

#[test]
fn only_owners_leave_approvals() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    server.url = hostile.url.clone();
    let [mut owner, _admin, mut member] = team(&server);
    let id = organization(&owner).id;
    sync(&mut member);
    let state = [7; 32];
    let approval = Identity::generate()
        .unwrap()
        .sign(Kind::OrgRootApproval, vault_state::root_approval(&state));
    let update = api::UpdateOrganization {
        org_id: id.into(),
        states: Vec::new(),
        approvals: vec![approval.encode().into()],
        pushes: Vec::new(),
        used_invitation: None,
    };
    hostile.call(&update).unwrap();
    assert_eq!(server.count("SELECT count(*) FROM org_approvals"), 0);
    sync(&mut owner);
}
