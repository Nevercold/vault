#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use vault_crypto::opaque::{Credential, LoggedIn, Login, Registration, Server, Slot};
use vault_crypto::*;
use vault_state::{Error as Invalid, Hash, Id, Kind, Member, MemberList, Role, Signed};

const USER: Id = [1; 16];
const OTHER_USER: Id = [2; 16];
const PASSWORD: &str = "correct horse battery staple";

fn password(secret_key: &SecretKey, text: &str) -> Credential {
    Credential::Password(PasswordInput::new(secret_key, text).unwrap())
}

fn register(server: &Server, credential: Credential, slot: Slot) -> (Vec<u8>, Kek) {
    let (registration, request) = Registration::start(credential).unwrap();
    let response = server.register(&request, &USER, slot).unwrap();
    let (record, kek) = registration.finish(&response, Level::One).unwrap();
    Server::check_record(&record).unwrap();
    (record, kek)
}

fn login(
    server: &Server,
    credential: Credential,
    slot: Slot,
    record: Option<&[u8]>,
    level: Level,
) -> Result<LoggedIn, Error> {
    let (login, request) = Login::start(credential)?;
    let (pending, response) = server.start_login(&request, &USER, slot, record)?;
    let result = login.finish(&response, level)?;
    let server_key = pending.finish(&result.finalization)?;
    assert_eq!(server_key, result.session_key);
    Ok(result)
}

#[test]
fn both_logins_recover_the_same_account_key() {
    let server = Server::generate();
    let secret_key = SecretKey::generate().unwrap();
    let recovery_key = RecoveryKey::generate().unwrap();
    let account_key = AccountKey::generate().unwrap();

    let cases = [
        (password(&secret_key, PASSWORD), Slot::Password),
        (Credential::Recovery(recovery_key), Slot::Recovery),
    ];
    // The state has to survive a restart of the server.
    let restarted = Server::from_bytes(&server.to_bytes()).unwrap();
    for (credential, slot) in cases {
        let kind = credential.wrap_kind();
        let (record, kek) = register(&server, credential.clone(), slot);
        let wrapped = account_key.wrap(&kek, &USER, kind).unwrap();
        let result = login(&restarted, credential, slot, Some(&record), Level::One).unwrap();
        let unwrapped = AccountKey::unwrap(&wrapped, &result.kek, &USER, kind).unwrap();
        assert_eq!(unwrapped.expose(), account_key.expose());
    }
}

#[test]
fn login_needs_password_secret_key_and_level() {
    let server = Server::generate();
    let secret_key = SecretKey::generate().unwrap();
    let right = password(&secret_key, PASSWORD);
    let (record, _) = register(&server, right.clone(), Slot::Password);
    let attempt = |credential, record: Option<&[u8]>, level| {
        login(&server, credential, Slot::Password, record, level).err()
    };

    let wrong_password = password(&secret_key, "correct horse battery stapler");
    let wrong_key = password(&SecretKey::generate().unwrap(), PASSWORD);
    let failed = Some(Error::InvalidLogin);
    assert_eq!(attempt(wrong_password, Some(&record), Level::One), failed);
    assert_eq!(attempt(wrong_key, Some(&record), Level::One), failed);
    assert_eq!(attempt(right.clone(), Some(&record), Level::Two), failed);
    assert_eq!(attempt(right.clone(), None, Level::One), failed);
    assert_eq!(attempt(right, Some(&record), Level::One), None);
}

#[test]
fn records_are_useless_without_the_server_state() {
    let secret_key = SecretKey::generate().unwrap();
    let credential = password(&secret_key, PASSWORD);
    let (record, _) = register(&Server::generate(), credential.clone(), Slot::Password);
    let result = login(
        &Server::generate(),
        credential,
        Slot::Password,
        Some(&record),
        Level::One,
    );
    assert_eq!(result.err(), Some(Error::InvalidLogin));
}

#[test]
fn responses_for_unknown_accounts_have_the_same_size() {
    let server = Server::generate();
    let credential = password(&SecretKey::generate().unwrap(), PASSWORD);
    let (record, _) = register(&server, credential.clone(), Slot::Password);
    let (_, request) = Login::start(credential).unwrap();
    let response = |record| {
        let (_, response) = server
            .start_login(&request, &USER, Slot::Password, record)
            .unwrap();
        response.len()
    };
    assert_eq!(response(Some(record.as_slice())), response(None));
}

#[test]
fn local_unlock() {
    let secret_key = SecretKey::generate().unwrap();
    let account_key = AccountKey::generate().unwrap();
    let salt = [5; 16];
    let kek = |text, salt| {
        PasswordInput::new(&secret_key, text)
            .unwrap()
            .local_kek(Level::One, salt)
            .unwrap()
    };
    let wrapped = account_key
        .wrap(&kek(PASSWORD, &salt), &USER, WrapKind::Local)
        .unwrap();
    let unwrap = |kek: Kek| AccountKey::unwrap(&wrapped, &kek, &USER, WrapKind::Local);

    assert!(unwrap(kek(PASSWORD, &salt)).is_ok());
    assert_eq!(unwrap(kek("wrong", &salt)).err(), Some(Error::Decrypt));
    assert_eq!(unwrap(kek(PASSWORD, &[6; 16])).err(), Some(Error::Decrypt));
}

#[test]
fn passwords_are_normalized_but_not_trimmed() {
    let secret_key = SecretKey::generate().unwrap();
    let account_key = AccountKey::generate().unwrap();
    let kek = |text| {
        PasswordInput::new(&secret_key, text)
            .unwrap()
            .local_kek(Level::One, &[0; 16])
            .unwrap()
    };
    let wrapped = account_key
        .wrap(&kek("gr\u{fc}n"), &USER, WrapKind::Local)
        .unwrap();
    let opens = |text| AccountKey::unwrap(&wrapped, &kek(text), &USER, WrapKind::Local).is_ok();
    assert!(opens("gru\u{308}n"));
    assert!(!opens("gr\u{fc}n "));
}

#[test]
fn account_key_wraps_are_bound_to_user_and_kind() {
    let kek = PasswordInput::new(&SecretKey::generate().unwrap(), PASSWORD)
        .unwrap()
        .local_kek(Level::One, &[0; 16])
        .unwrap();
    let account_key = AccountKey::generate().unwrap();
    let wrapped = account_key.wrap(&kek, &USER, WrapKind::Local).unwrap();
    let error = |user, kind| AccountKey::unwrap(&wrapped, &kek, user, kind).err();
    assert_eq!(error(&USER, WrapKind::Local), None);
    assert_eq!(error(&OTHER_USER, WrapKind::Local), Some(Error::Decrypt));
    assert_eq!(error(&USER, WrapKind::Opaque), Some(Error::Decrypt));
    assert_eq!(error(&USER, WrapKind::Quick), Some(Error::Decrypt));
}

#[test]
fn unknown_levels_are_rejected() {
    assert_eq!(Level::from_number(0), Err(Error::UnknownLevel));
    assert_eq!(Level::from_number(3), Err(Error::UnknownLevel));
    assert_eq!(Level::from_number(2), Ok(Level::CURRENT));
}

#[test]
fn items_are_bound_to_their_position() {
    let vault_key = VaultKey::generate().unwrap();
    let item = ItemRef {
        vault_id: [1; 32],
        item_id: [2; 16],
        revision: 3,
    };
    let sealed = SealedItem::seal(&vault_key, &item, b"secret").unwrap();
    assert_eq!(
        sealed.open(&vault_key, &item).unwrap().as_slice(),
        b"secret"
    );

    let moved = [
        ItemRef {
            vault_id: [9; 32],
            ..item
        },
        ItemRef {
            item_id: [9; 16],
            ..item
        },
        ItemRef {
            revision: 2,
            ..item
        },
    ];
    for position in moved {
        assert_eq!(sealed.open(&vault_key, &position), Err(Error::Decrypt));
    }
    for index in [0, 30, sealed.ciphertext.len() - 1] {
        let mut damaged = sealed.clone();
        damaged.ciphertext[index] ^= 1;
        assert_eq!(damaged.open(&vault_key, &item), Err(Error::Decrypt));
    }
    let truncated = SealedItem {
        ciphertext: vec![0; 10],
        ..sealed.clone()
    };
    assert_eq!(truncated.open(&vault_key, &item), Err(Error::Decrypt));

    // Same content, but a new key and nonce every time.
    let again = SealedItem::seal(&vault_key, &item, b"secret").unwrap();
    assert_ne!(again.ciphertext, sealed.ciphertext);
}

#[test]
fn identity_round_trip() {
    let account_key = AccountKey::generate().unwrap();
    let identity = Identity::generate().unwrap();
    let sealed = identity.seal(&account_key, &USER, 1).unwrap();
    let opened = Identity::open(&sealed, &account_key, &USER, 1).unwrap();
    assert_eq!(opened.fingerprint(), identity.fingerprint());
    // Ed25519 is deterministic, so equal bundles mean equal keys.
    assert_eq!(
        opened.key_bundle(&USER, 1).unwrap(),
        identity.key_bundle(&USER, 1).unwrap()
    );
    assert!(Identity::open(&sealed, &account_key, &USER, 2).is_err());
    assert!(Identity::open(&sealed, &account_key, &OTHER_USER, 1).is_err());
}

#[test]
fn key_bundles_must_match_the_pinned_identity() {
    let identity = Identity::generate().unwrap();
    let print = identity.fingerprint();
    let bundle = identity.key_bundle(&USER, 2).unwrap();
    assert_eq!(
        KeyBundle::verify(&bundle, &USER, &print, 2)
            .unwrap()
            .number(),
        2
    );
    let error = |signed: &Signed, user, min| KeyBundle::verify(signed, user, &print, min).err();
    assert_eq!(error(&bundle, &USER, 3), Some(Error::StaleKeyBundle));
    assert_eq!(
        error(&bundle, &OTHER_USER, 1),
        Some(Invalid::WrongSubject.into())
    );
    let substituted = Identity::generate().unwrap().key_bundle(&USER, 2).unwrap();
    assert_eq!(
        error(&substituted, &USER, 1),
        Some(Invalid::NotPermitted.into())
    );
}

struct Sharing {
    owner: Identity,
    reader: Identity,
    reader_keys: KeyBundle,
    members: MemberList,
    vault_key: VaultKey,
}

const VAULT: Hash = [7; 32];

impl Sharing {
    fn new() -> Self {
        let owner = Identity::generate().unwrap();
        let reader = Identity::generate().unwrap();
        let member = |user_id, identity: &Identity, role| Member {
            user_id,
            fingerprint: identity.fingerprint(),
            role,
        };
        let members = MemberList {
            vault_id: VAULT,
            number: 1,
            previous: None,
            members: vec![
                member(USER, &owner, Role::Owner),
                member(OTHER_USER, &reader, Role::Read),
            ],
            organization: None,
        };
        let bundle = reader.key_bundle(&OTHER_USER, 1).unwrap();
        let reader_keys =
            KeyBundle::verify(&bundle, &OTHER_USER, &reader.fingerprint(), 1).unwrap();
        Sharing {
            owner,
            reader,
            reader_keys,
            members,
            vault_key: VaultKey::generate().unwrap(),
        }
    }

    fn share(&self, sender: &Identity, vault_id: &Hash, role: Role) -> Signed {
        Share::create(
            sender,
            &self.reader_keys,
            vault_id,
            4,
            role,
            &self.vault_key,
        )
        .unwrap()
    }

    fn open(&self, share: &Signed) -> Result<Share, Error> {
        Share::open(share, &self.reader, &OTHER_USER, &self.members)
    }
}

#[test]
fn recipient_opens_a_share_from_the_owner() {
    let s = Sharing::new();
    let share = s.share(&s.owner, &VAULT, Role::Read);
    // As it arrives from the server.
    let share = Signed::decode(&share.encode()).unwrap();
    let opened = s.open(&share).unwrap();
    assert_eq!(opened.vault_key.expose(), s.vault_key.expose());
    assert_eq!((opened.key_epoch, opened.role), (4, Role::Read));
}

#[test]
fn shares_from_unauthorized_senders_are_rejected() {
    let s = Sharing::new();
    let not_permitted = Some(Invalid::NotPermitted.into());
    let stranger = Identity::generate().unwrap();
    let from_stranger = s.share(&stranger, &VAULT, Role::Read);
    assert_eq!(s.open(&from_stranger).err(), not_permitted);
    let from_reader = s.share(&s.reader, &VAULT, Role::Read);
    assert_eq!(s.open(&from_reader).err(), not_permitted);
    let wrong_role = s.share(&s.owner, &VAULT, Role::Write);
    assert_eq!(s.open(&wrong_role).err(), not_permitted);
}

#[test]
fn shares_are_bound_to_vault_and_recipient() {
    let s = Sharing::new();
    let wrong_subject = Some(Invalid::WrongSubject.into());
    let other_vault = s.share(&s.owner, &[8; 32], Role::Read);
    assert_eq!(s.open(&other_vault).err(), wrong_subject);

    let share = s.share(&s.owner, &VAULT, Role::Read);
    let result = Share::open(&share, &s.owner, &USER, &s.members);
    assert_eq!(result.err(), wrong_subject);
}

#[test]
fn hpke_context_is_authenticated() {
    // A manager re-signs a share after changing its key epoch.
    let s = Sharing::new();
    let share = s.share(&s.owner, &VAULT, Role::Read);
    let (payload, _) = share.verify(Kind::Share).unwrap();
    let mut changed = payload.to_vec();
    // 1: 1, 2: 32 bytes with a two byte head, then key 3 and its value.
    let position = 1 + 2 + 1 + 2 + 32 + 1;
    assert_eq!(changed[position], 4);
    changed[position] = 5;
    let resigned = s.owner.sign(Kind::Share, changed);
    assert_eq!(s.open(&resigned).err(), Some(Error::Decrypt));
}

#[test]
fn secrets_do_not_appear_in_debug_output() {
    let key = VaultKey::from_bytes([0xab; 32]);
    assert_eq!(format!("{key:?}"), "VaultKey(..)");
}
