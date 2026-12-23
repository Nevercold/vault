//! Checks `spec/vectors/keys.json`. Every value in it either follows from the
//! inputs or can be decrypted to them.
//!
//! After a change of the format, write the file again with
//! `cargo test -p vault-crypto --test vectors -- --ignored`.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::path::PathBuf;

use serde_json::{Map, Value, json};
use vault_crypto::*;
use vault_state::{Genesis, Hash, Id, Kind, Manifest, Member, MemberList, Role, Signed};

const USER: Id = [0x11; 16];
const CONTACT: Id = [0x22; 16];
const ITEM: ItemRef = ItemRef {
    vault_id: [0x33; 32],
    item_id: [0x44; 16],
    revision: 5,
};
const BLOCK: BlockRef = BlockRef {
    vault_id: ITEM.vault_id,
    item_id: ITEM.item_id,
    attachment_id: [0x55; 16],
    number: 0,
    last: true,
};
const SALT: [u8; 16] = [0x66; 16];
const SECRET: [u8; 32] = [0x77; 32];
/// Contains a letter that NFC changes.
const PASSWORD: &str = "Ame\u{301}lie likes staples";
const PLAINTEXT: &[u8] = b"plaintext";

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/keys.json")
}

fn hex(bytes: impl AsRef<[u8]>) -> Value {
    let digits = bytes.as_ref().iter().map(|byte| format!("{byte:02x}"));
    Value::String(digits.collect())
}

fn unhex(value: &Value) -> Vec<u8> {
    let digits = value.as_str().unwrap().as_bytes();
    let pairs = digits.as_chunks::<2>().0.iter();
    pairs
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn secret_key() -> SecretKey {
    SecretKey::from_bytes(std::array::from_fn(|i| i as u8))
}

fn recovery_key() -> RecoveryKey {
    RecoveryKey::from_bytes([0x88; 32])
}

fn account_key() -> AccountKey {
    AccountKey::from_bytes([0x99; 32])
}

fn vault_key() -> VaultKey {
    VaultKey::from_bytes([0xaa; 32])
}

fn quick_key() -> QuickKey {
    QuickKey::from_bytes([0xbb; 32])
}

fn attachment_key() -> AttachmentKey {
    AttachmentKey::from_bytes([0xcc; 32])
}

fn local_kek() -> Kek {
    let input = PasswordInput::new(&secret_key(), PASSWORD).unwrap();
    input.local_kek(Level::One, &SALT).unwrap()
}

fn join_request(fingerprint: Hash) -> JoinRequest {
    JoinRequest {
        org_id: [0xdd; 32],
        invitation_id: [0xee; 16],
        user_id: USER,
        fingerprint,
    }
}

fn members(owner: Hash, reader: Hash) -> MemberList {
    let member = |user_id, fingerprint, role| Member {
        user_id,
        fingerprint,
        role,
    };
    MemberList {
        vault_id: ITEM.vault_id,
        number: 1,
        previous: None,
        members: vec![
            member(USER, owner, Role::Owner),
            member(CONTACT, reader, Role::Read),
        ],
        organization: None,
    }
}

/// Values that contain nothing random.
fn derived(owner: &Identity, reader: &Identity) -> Map<String, Value> {
    let genesis = Genesis {
        random: [1; 32],
        owner: owner.fingerprint(),
        organization: None,
    };
    let manifest = Manifest {
        vault_id: ITEM.vault_id,
        seq: 2,
        key_epoch: 1,
        parents: vec![[2; 32]],
        items_root: [3; 32],
        list_number: 1,
        list_hash: [4; 32],
    };
    let members = members(owner.fingerprint(), reader.fingerprint());
    let request = join_request(owner.fingerprint());
    let signed = |kind, payload| hex(owner.sign(kind, payload).encode());
    let values = json!({
        "secret_key_text": *secret_key().to_text(),
        "recovery_key_words": *recovery_key().to_words().unwrap(),
        "fingerprint": hex(owner.fingerprint()),
        "contact_fingerprint": hex(reader.fingerprint()),
        "key_bundle": hex(owner.key_bundle(&USER, 1).unwrap().encode()),
        "vault_genesis": signed(Kind::VaultGenesis, genesis.encode()),
        "vault_genesis_id": hex(genesis.vault_id()),
        "member_list": signed(Kind::MemberList, members.encode()),
        "member_list_hash": hex(members.hash()),
        "manifest": signed(Kind::Manifest, manifest.encode()),
        "manifest_hash": hex(manifest.hash()),
        "org_login_nonce": login_nonce(&request.org_id, &USER, &request.fingerprint),
        "org_join_code": hex(request.code(&SECRET).unwrap()),
    });
    values.as_object().unwrap().clone()
}

/// The inputs, so that other implementations need nothing but the file.
fn inputs() -> Value {
    json!({
        "user_id": hex(USER),
        "contact_user_id": hex(CONTACT),
        "vault_id": hex(ITEM.vault_id),
        "key_epoch": 1,
        "item_id": hex(ITEM.item_id),
        "item_revision": ITEM.revision,
        "attachment_id": hex(BLOCK.attachment_id),
        "local_salt": hex(SALT),
        "local_level": 1,
        "master_password": PASSWORD,
        "secret_key": hex(secret_key().expose()),
        "recovery_key": hex(recovery_key().expose()),
        "account_key": hex(account_key().expose()),
        "vault_key": hex(vault_key().expose()),
        "quick_key": hex(quick_key().expose()),
        "attachment_key": hex(attachment_key().expose()),
        "org_id": hex(join_request([0; 32]).org_id),
        "org_invitation_id": hex(join_request([0; 32]).invitation_id),
        "org_invitation_secret": hex(SECRET),
        "plaintext": hex(PLAINTEXT),
    })
}

#[test]
#[ignore = "replaces the test vectors"]
fn write() {
    let (owner, reader) = (Identity::generate().unwrap(), Identity::generate().unwrap());
    let key = account_key();
    let bundle = reader.key_bundle(&CONTACT, 1).unwrap();
    let bundle = KeyBundle::verify(&bundle, &CONTACT, &reader.fingerprint(), 1).unwrap();
    let share = Share::create(&owner, &bundle, &ITEM.vault_id, 1, Role::Read, &vault_key());
    let quick_kek = quick_key().kek().unwrap();
    let vectors = json!({
        "inputs": inputs(),
        "derived": derived(&owner, &reader),
        "sealed": {
            "account_key_local": hex(key.wrap(&local_kek(), &USER, WrapKind::Local).unwrap()),
            "account_key_quick": hex(key.wrap(&quick_kek, &USER, WrapKind::Quick).unwrap()),
            "identity": hex(owner.seal(&key, &USER, 1).unwrap()),
            "contact_identity": hex(reader.seal(&key, &CONTACT, 1).unwrap()),
            "vault_key": hex(vault_key().wrap(&key, &ITEM.vault_id, 1).unwrap()),
            "item": hex(SealedItem::seal(&vault_key(), &ITEM, PLAINTEXT).unwrap().encode()),
            "item_list": hex(seal_list(&vault_key(), &ITEM.vault_id, 2, PLAINTEXT).unwrap()),
            "attachment_block": hex(attachment_key().seal(&BLOCK, PLAINTEXT).unwrap()),
            "local_state": hex(key.seal_local(&USER, PLAINTEXT).unwrap()),
            "share": hex(share.unwrap().encode()),
        },
    });
    let text = serde_json::to_string_pretty(&vectors).unwrap();
    std::fs::write(path(), text + "\n").unwrap();
}

#[test]
fn vectors_are_met() {
    let vectors: Value = serde_json::from_slice(&std::fs::read(path()).unwrap()).unwrap();
    assert_eq!(vectors["inputs"], inputs());
    let sealed = |name: &str| unhex(&vectors["sealed"][name]);

    let key = account_key();
    let open = |name, id| Identity::open(&sealed(name), &key, id, 1).unwrap();
    let owner = open("identity", &USER);
    let reader = open("contact_identity", &CONTACT);
    for (name, value) in derived(&owner, &reader) {
        assert_eq!(vectors["derived"][&name], value, "{name}");
    }

    for (name, kek, kind) in [
        ("account_key_local", local_kek(), WrapKind::Local),
        (
            "account_key_quick",
            quick_key().kek().unwrap(),
            WrapKind::Quick,
        ),
    ] {
        let opened = AccountKey::unwrap(&sealed(name), &kek, &USER, kind).unwrap();
        assert_eq!(opened.expose(), key.expose(), "{name}");
    }
    let opened = VaultKey::unwrap(&sealed("vault_key"), &key, &ITEM.vault_id, 1).unwrap();
    assert_eq!(opened.expose(), vault_key().expose());
    let item = SealedItem::decode(&sealed("item")).unwrap();
    assert_eq!(
        item.open(&vault_key(), &ITEM).unwrap().as_slice(),
        PLAINTEXT
    );
    let list = open_list(&vault_key(), &ITEM.vault_id, 2, &sealed("item_list")).unwrap();
    assert_eq!(list.as_slice(), PLAINTEXT);
    let block = attachment_key().open(&BLOCK, &sealed("attachment_block"));
    assert_eq!(block.unwrap().as_slice(), PLAINTEXT);
    let local = key.open_local(&USER, &sealed("local_state")).unwrap();
    assert_eq!(local.as_slice(), PLAINTEXT);

    let share = Signed::decode(&sealed("share")).unwrap();
    let members = members(owner.fingerprint(), reader.fingerprint());
    let share = Share::open(&share, &reader, &CONTACT, &members).unwrap();
    assert_eq!((share.key_epoch, share.role), (1, Role::Read));
    assert_eq!(share.vault_key.expose(), vault_key().expose());
}
