//! Test cases from section 11 of `spec/state-model.md`.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use ed25519_dalek::SigningKey;
use vault_state::cbor::Value;
use vault_state::*;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn print(key: &SigningKey) -> Hash {
    fingerprint(&key.verifying_key().to_bytes())
}

fn member(seed: u8, role: Role) -> Member {
    Member {
        user_id: [seed; 16],
        fingerprint: print(&key(seed)),
        role,
    }
}

const OWNER: u8 = 1;
const MANAGER: u8 = 2;
const WRITER: u8 = 3;
const READER: u8 = 4;

struct Fixture {
    genesis: Genesis,
    list: MemberList,
}

impl Fixture {
    fn new() -> Self {
        let genesis = Genesis {
            random: [7; 32],
            owner: print(&key(OWNER)),
            organization: None,
        };
        let list = MemberList {
            vault_id: genesis.vault_id(),
            number: 1,
            previous: None,
            members: vec![
                member(OWNER, Role::Owner),
                member(MANAGER, Role::Manage),
                member(WRITER, Role::Write),
                member(READER, Role::Read),
            ],
            organization: None,
        };
        Fixture { genesis, list }
    }

    fn signed_list(&self) -> Signed {
        sign_list(&self.list, OWNER)
    }

    fn next_list(&self, members: Vec<Member>) -> MemberList {
        MemberList {
            number: 2,
            previous: Some(self.list.hash()),
            members,
            ..self.list.clone()
        }
    }

    fn first(&self) -> Manifest {
        Manifest {
            vault_id: self.genesis.vault_id(),
            seq: 1,
            key_epoch: 1,
            parents: vec![],
            items_root: [0; 32],
            list_number: 1,
            list_hash: self.list.hash(),
        }
    }

    /// Manifests 1 to `n`, so that `line[i]` has `seq` i + 1.
    fn line(&self, n: usize) -> Vec<Manifest> {
        let mut line = vec![self.first()];
        while line.len() < n {
            line.push(child(&[&line[line.len() - 1]], 0));
        }
        line
    }

    fn open(&self, manifest: &Manifest) -> Vault {
        Vault::open(
            &self.genesis.vault_id(),
            &Signed::sign(Kind::VaultGenesis, self.genesis.encode(), &key(OWNER)),
            &[self.signed_list()],
            &sign(manifest, OWNER),
            &[],
            None,
        )
        .unwrap()
    }

    /// A device that followed the whole line.
    fn device_at(&self, line: &[Manifest]) -> Vault {
        let mut vault = self.open(&line[0]);
        if line.len() > 1 {
            let head = &line[line.len() - 1];
            let result = vault.accept(&sign(head, OWNER), &headers(line), &[], None);
            assert_eq!(result, Ok(Outcome::Advanced));
        }
        vault
    }
}

fn child(parents: &[&Manifest], tag: u8) -> Manifest {
    let mut hashes: Vec<Hash> = parents.iter().map(|p| p.hash()).collect();
    hashes.sort();
    Manifest {
        seq: parents.iter().map(|p| p.seq).max().unwrap() + 1,
        parents: hashes,
        items_root: [tag; 32],
        ..parents[0].clone()
    }
}

fn sign(manifest: &Manifest, seed: u8) -> Signed {
    Signed::sign(Kind::Manifest, manifest.encode(), &key(seed))
}

fn sign_list(list: &MemberList, seed: u8) -> Signed {
    Signed::sign(Kind::MemberList, list.encode(), &key(seed))
}

fn headers(manifests: &[Manifest]) -> Vec<Vec<u8>> {
    manifests.iter().map(Manifest::encode).collect()
}

// Case 1

#[test]
fn catches_up_when_all_headers_are_present() {
    let f = Fixture::new();
    let line = f.line(50);
    let mut vault = f.device_at(&line[..10]);
    let result = vault.accept(&sign(&line[49], WRITER), &headers(&line[10..49]), &[], None);
    assert_eq!(result, Ok(Outcome::Advanced));
    assert_eq!(vault.manifest().unwrap().seq, 50);
}

#[test]
fn missing_header_leaves_state_untouched() {
    let f = Fixture::new();
    let line = f.line(50);
    let mut vault = f.device_at(&line[..10]);
    let mut incomplete = headers(&line[10..49]);
    incomplete.remove(20);
    let result = vault.accept(&sign(&line[49], WRITER), &incomplete, &[], None);
    assert_eq!(result, Err(Error::MissingHeader));
    assert_eq!(*vault.head(), line[9].hash());
}

// Case 2

#[test]
fn restored_server_is_detected_as_behind() {
    let f = Fixture::new();
    let line = f.line(50);
    let mut a = f.device_at(&line[..48]);
    let mut b = f.device_at(&line);

    let server = sign(&line[39], OWNER);
    assert_eq!(a.accept(&server, &[], &[], None), Ok(Outcome::ServerBehind));
    assert_eq!(b.accept(&server, &[], &[], None), Ok(Outcome::ServerBehind));

    let server = sign(&line[47], OWNER);
    assert_eq!(a.accept(&server, &[], &[], None), Ok(Outcome::Unchanged));
    assert_eq!(b.accept(&server, &[], &[], None), Ok(Outcome::ServerBehind));

    let server = sign(&line[49], OWNER);
    let result = a.accept(&server, &headers(&line[48..49]), &[], None);
    assert_eq!(result, Ok(Outcome::Advanced));
}

#[test]
fn server_with_an_older_member_list_is_behind() {
    let f = Fixture::new();
    let first = f.first();
    let mut vault = f.open(&first);
    let list = f.next_list(vec![member(OWNER, Role::Owner)]);
    let second = Manifest {
        list_number: 2,
        list_hash: list.hash(),
        ..child(&[&first], 0)
    };
    let result = vault.accept(&sign(&second, OWNER), &[], &[sign_list(&list, OWNER)], None);
    assert_eq!(result, Ok(Outcome::Advanced));
    let result = vault.accept(&sign(&first, OWNER), &[], &[f.signed_list()], None);
    assert_eq!(result, Ok(Outcome::ServerBehind));
}

// Case 3

#[test]
fn merge_after_restore_is_accepted_by_every_device() {
    let f = Fixture::new();
    let line = f.line(50);
    let mut a = f.device_at(&line[..48]);
    let mut b = f.device_at(&line);
    let mut c = f.device_at(&line[..40]);

    let other = child(&[&line[39]], 9);
    let result = b.accept(&sign(&other, WRITER), &[], &[], None);
    assert_eq!(
        result,
        Ok(Outcome::Fork {
            signer_may_write: true
        })
    );
    assert_eq!(*b.head(), line[49].hash());

    let merge = child(&[&line[49], &other], 10);
    assert_eq!(merge.seq, 51);
    let mut all = headers(&line[40..]);
    all.push(other.encode());
    for device in [&mut a, &mut b, &mut c] {
        let result = device.accept(&sign(&merge, OWNER), &all, &[], None);
        assert_eq!(result, Ok(Outcome::Advanced));
    }
}

// Case 4

#[test]
fn removed_member_cannot_write_with_the_old_list() {
    let f = Fixture::new();
    let first = f.first();
    let mut vault = f.open(&first);
    let list = f.next_list(vec![member(OWNER, Role::Owner)]);
    let second = Manifest {
        list_number: 2,
        list_hash: list.hash(),
        ..child(&[&first], 0)
    };
    let signed_list = sign_list(&list, OWNER);
    vault
        .accept(&sign(&second, OWNER), &[], &[signed_list], None)
        .unwrap();

    // On top of the new state, but referencing the old list.
    let old_list = Manifest {
        list_number: 1,
        list_hash: f.list.hash(),
        ..child(&[&second], 1)
    };
    let result = vault.accept(&sign(&old_list, WRITER), &[], &[], None);
    assert_eq!(result, Err(Error::InvalidManifest));

    // Referencing the new list, which does not contain the signer.
    let result = vault.accept(&sign(&child(&[&second], 1), WRITER), &[], &[], None);
    assert_eq!(result, Err(Error::NotPermitted));

    // On top of the old state. This is a fork that must not be merged.
    let result = vault.accept(&sign(&child(&[&first], 1), WRITER), &[], &[], None);
    assert_eq!(
        result,
        Ok(Outcome::Fork {
            signer_may_write: false
        })
    );
}

#[test]
fn newer_list_invalidates_a_manifest_that_ignores_it() {
    let f = Fixture::new();
    let first = f.first();
    let mut vault = f.open(&first);
    let list = f.next_list(vec![member(OWNER, Role::Owner)]);
    let result = vault.accept(
        &sign(&child(&[&first], 1), WRITER),
        &[],
        &[sign_list(&list, OWNER)],
        None,
    );
    assert_eq!(result, Err(Error::StaleMemberList));
}

#[test]
fn readers_cannot_write() {
    let f = Fixture::new();
    let first = f.first();
    let mut vault = f.open(&first);
    let result = vault.accept(&sign(&child(&[&first], 1), READER), &[], &[], None);
    assert_eq!(result, Err(Error::NotPermitted));
}

#[test]
fn member_lists_have_to_be_in_order() {
    let f = Fixture::new();
    let forge = |number, previous| MemberList {
        number,
        previous,
        members: vec![member(WRITER, Role::Owner)],
        ..f.list.clone()
    };
    let open = |lists: &[Signed]| {
        Vault::open(
            &f.genesis.vault_id(),
            &Signed::sign(Kind::VaultGenesis, f.genesis.encode(), &key(OWNER)),
            lists,
            &sign(&f.first(), OWNER),
            &[],
            None,
        )
        .map(drop)
    };
    let planted = sign_list(&forge(0, None), WRITER);
    let result = open(&[f.signed_list(), planted.clone()]);
    assert_eq!(result, Err(Error::InvalidMemberList));
    assert!(open(&[planted, f.signed_list()]).is_err());
    let twice = open(&[f.signed_list(), f.signed_list()]);
    assert_eq!(twice, Err(Error::DivergedMemberLists));

    // An older one after valid new ones, on a device that knows the vault.
    let first = f.first();
    let second = f.next_list(f.list.members.clone());
    let third = MemberList {
        number: 3,
        previous: Some(second.hash()),
        ..second.clone()
    };
    let fork = Manifest {
        items_root: [1; 32],
        ..first.clone()
    };
    let lists = [
        sign_list(&second, OWNER),
        sign_list(&third, OWNER),
        sign_list(&forge(2, Some(f.list.hash())), WRITER),
    ];
    let result = f
        .open(&first)
        .accept(&sign(&fork, WRITER), &[], &lists, None);
    assert_eq!(result, Err(Error::DivergedMemberLists));
}

#[test]
fn stored_member_lists_are_verified_again() {
    let f = Fixture::new();
    let second = f.next_list(f.list.members.clone());
    let reload = |lists: &[Signed], newest: &MemberList| {
        let head = Manifest {
            list_number: newest.number,
            list_hash: newest.hash(),
            ..f.first()
        };
        let (hash, headers) = (head.hash(), [head.encode()]);
        Vault::reload(f.genesis.clone(), lists, hash, &headers).map(drop)
    };
    let lists = [f.signed_list(), sign_list(&second, OWNER)];
    assert_eq!(reload(&lists, &second), Ok(()));
    let newest = reload(&lists, &f.list);
    assert_eq!(newest, Err(Error::DivergedMemberLists));
    assert!(reload(&lists[1..], &second).is_err());
    let forged = [f.signed_list(), sign_list(&second, WRITER)];
    assert_eq!(reload(&forged, &second), Err(Error::NotPermitted));
}

// Case 5

#[test]
fn higher_seq_without_common_line_is_a_fork() {
    let f = Fixture::new();
    let line = f.line(10);
    let mut vault = f.device_at(&line);
    let mut other = vec![child(&[&line[4]], 9)];
    while other.len() < 20 {
        other.push(child(&[&other[other.len() - 1]], 9));
    }
    let result = vault.accept(&sign(&other[19], OWNER), &headers(&other), &[], None);
    assert_eq!(
        result,
        Ok(Outcome::Fork {
            signer_may_write: true
        })
    );
    assert_eq!(*vault.head(), line[9].hash());
}

// Case 6

#[test]
fn signature_is_bound_to_its_type() {
    let payload = Fixture::new().first().encode();
    let signed = Signed::sign(Kind::MemberList, payload.clone(), &key(OWNER));
    assert_eq!(signed.verify(Kind::Manifest), Err(Error::WrongType));

    // Relabel the envelope while keeping the signature.
    let Value::Map(mut entries) = Value::decode(&signed.encode()).unwrap() else {
        panic!("envelope is a map");
    };
    entries[0].1 = Value::Text(Kind::Manifest.name().into());
    let relabeled = Signed::decode(&Value::Map(entries).encode()).unwrap();
    assert_eq!(relabeled.verify(Kind::Manifest), Err(Error::Signature));
}

// Case 7

fn change_list(members: Vec<Member>, signer: u8) -> Result<Outcome, Error> {
    let f = Fixture::new();
    let first = f.first();
    let list = f.next_list(members);
    let next = Manifest {
        list_number: 2,
        list_hash: list.hash(),
        ..child(&[&first], 0)
    };
    f.open(&first)
        .accept(&sign(&next, OWNER), &[], &[sign_list(&list, signer)], None)
}

#[test]
fn managers_cannot_grant_privileged_roles() {
    let mut takeover = Fixture::new().list.members;
    takeover[0].role = Role::Read;
    takeover[1].role = Role::Owner;
    assert_eq!(change_list(takeover, MANAGER), Err(Error::NotPermitted));

    let mut promotion = Fixture::new().list.members;
    promotion[2].role = Role::Manage;
    assert_eq!(
        change_list(promotion.clone(), MANAGER),
        Err(Error::NotPermitted)
    );
    assert_eq!(change_list(promotion, OWNER), Ok(Outcome::Advanced));

    let mut without_owner = Fixture::new().list.members;
    without_owner.remove(0);
    assert_eq!(
        change_list(without_owner, MANAGER),
        Err(Error::InvalidMemberList)
    );
}

#[test]
fn managers_can_change_ordinary_members_and_leave() {
    let mut changed = Fixture::new().list.members;
    changed.remove(3);
    changed[2].role = Role::Read;
    assert_eq!(change_list(changed, MANAGER), Ok(Outcome::Advanced));

    let mut left = Fixture::new().list.members;
    left.remove(1);
    assert_eq!(change_list(left, MANAGER), Ok(Outcome::Advanced));
}

#[test]
fn writers_cannot_change_the_member_list() {
    let mut changed = Fixture::new().list.members;
    changed.remove(3);
    assert_eq!(change_list(changed, WRITER), Err(Error::NotPermitted));
}

// Case 8

#[test]
fn manifest_rules_are_enforced() {
    let f = Fixture::new();
    let mut line = f.line(3);
    line[2].key_epoch = 2;
    let good = child(&[&line[2]], 0);
    let bad = [
        Manifest {
            vault_id: [9; 32],
            ..good.clone()
        },
        Manifest {
            seq: 5,
            ..good.clone()
        },
        Manifest {
            seq: 3,
            ..good.clone()
        },
        Manifest {
            key_epoch: 1,
            ..good.clone()
        },
        Manifest {
            list_number: 0,
            ..good.clone()
        },
        Manifest {
            parents: vec![],
            ..good.clone()
        },
    ];
    for manifest in bad {
        let mut vault = f.device_at(&line);
        let result = vault.accept(&sign(&manifest, OWNER), &[], &[], None);
        assert!(result.is_err(), "accepted {manifest:?}");
        assert_eq!(*vault.head(), line[2].hash());
    }
    let mut vault = f.device_at(&line);
    let result = vault.accept(&sign(&good, OWNER), &[], &[], None);
    assert_eq!(result, Ok(Outcome::Advanced));
}

#[test]
fn rules_also_apply_to_intermediate_headers() {
    let f = Fixture::new();
    let line = f.line(2);
    let mut vault = f.device_at(&line);
    let skipped = Manifest {
        seq: 7,
        ..child(&[&line[1]], 0)
    };
    let head = child(&[&skipped], 0);
    let result = vault.accept(&sign(&head, OWNER), &[skipped.encode()], &[], None);
    assert_eq!(result, Err(Error::InvalidManifest));
}

// Case 9

#[test]
fn only_canonical_encodings_are_accepted() {
    let rejected: [&[u8]; 11] = [
        &[],
        &[0xa2, 0x01, 0x00, 0x01, 0x00], // duplicate key
        &[0xa2, 0x02, 0x00, 0x01, 0x00], // unsorted keys
        &[0x00, 0x00],                   // trailing byte
        &[0x18, 0x17],                   // 23 in two bytes
        &[0x19, 0x00, 0xff],             // 255 in three bytes
        &[0x9f, 0xff],                   // indefinite array
        &[0x20],                         // negative integer
        &[0xf5],                         // boolean
        &[0x42, 0x00],                   // truncated byte string
        &[0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
    ];
    for input in rejected {
        assert_eq!(Value::decode(input), Err(Error::Encoding), "{input:02x?}");
    }
    assert_eq!(Value::decode(&[0x81; 5000]), Err(Error::Encoding));

    let Value::Map(mut entries) = Value::decode(&Fixture::new().first().encode()).unwrap() else {
        panic!("manifest is a map");
    };
    entries.push((9, Value::Null));
    let unknown_key = Value::Map(entries).encode();
    assert_eq!(Manifest::decode(&unknown_key), Err(Error::Encoding));
}

#[test]
fn integers_round_trip_at_size_boundaries() {
    for n in [
        0,
        23,
        24,
        255,
        256,
        65_535,
        65_536,
        u32::MAX.into(),
        1 << 32,
        u64::MAX,
    ] {
        let value = Value::Uint(n);
        assert_eq!(Value::decode(&value.encode()), Ok(value));
    }
}

// Case 10

fn device(id: u8) -> Device {
    Device {
        id: [id; 16],
        public_key: vec![id; 33],
    }
}

fn account(devices: Vec<Device>) -> AccountState {
    AccountState {
        user_id: [1; 16],
        number: 1,
        previous: None,
        identity: print(&key(OWNER)),
        opaque_level: 2,
        opaque_record: Some([1; 32]),
        recovery_record: [2; 32],
        min_format: 1,
        devices,
    }
}

fn after(previous: &AccountState) -> AccountState {
    AccountState {
        number: previous.number + 1,
        previous: Some(previous.hash()),
        ..previous.clone()
    }
}

fn sign_account(state: &AccountState, seed: u8) -> Signed {
    Signed::sign(Kind::AccountState, state.encode(), &key(seed))
}

#[test]
fn removed_devices_cannot_return() {
    let one = account(vec![device(1), device(2)]);
    let two = AccountState {
        devices: vec![device(1)],
        ..after(&one)
    };
    let three = AccountState {
        devices: vec![device(1), device(2)],
        ..after(&two)
    };
    let states = [&one, &two, &three].map(|s| sign_account(s, OWNER));
    let identity = print(&key(OWNER));
    let mut chain = AccountChain::open(&[1; 16], &identity, &states[..2]).unwrap();
    let result = chain.advance(&states[2..]);
    assert_eq!(result, Err(Error::InvalidAccountState));
    assert_eq!(chain.current().number, 2);
}

#[test]
fn account_state_cannot_be_downgraded_or_replaced() {
    let one = account(vec![device(1)]);
    let identity = print(&key(OWNER));
    let mut chain = AccountChain::open(&[1; 16], &identity, &[sign_account(&one, OWNER)]).unwrap();

    let next = after(&one);
    let swapped_key = Device {
        public_key: vec![9; 33],
        ..device(1)
    };
    let bad = [
        AccountState {
            opaque_level: 1,
            ..next.clone()
        },
        AccountState {
            min_format: 0,
            ..next.clone()
        },
        AccountState {
            previous: Some([0; 32]),
            ..next.clone()
        },
        AccountState {
            devices: vec![swapped_key],
            ..next.clone()
        },
    ];
    for state in bad {
        let result = chain.advance(&[sign_account(&state, OWNER)]);
        assert_eq!(result, Err(Error::InvalidAccountState));
    }

    // Signed by someone else, first with our identity and then with theirs.
    let result = chain.advance(&[sign_account(&next, WRITER)]);
    assert_eq!(result, Err(Error::NotPermitted));
    let foreign = AccountState {
        identity: print(&key(WRITER)),
        ..next.clone()
    };
    let result = chain.advance(&[sign_account(&foreign, WRITER)]);
    assert_eq!(result, Err(Error::WrongSubject));

    assert_eq!(chain.advance(&[sign_account(&next, OWNER)]), Ok(()));
}

// Genesis

#[test]
fn vault_cannot_be_opened_with_a_foreign_genesis() {
    let f = Fixture::new();
    let foreign = Genesis {
        random: [7; 32],
        owner: print(&key(WRITER)),
        organization: None,
    };
    let result = Vault::open(
        &f.genesis.vault_id(),
        &Signed::sign(Kind::VaultGenesis, foreign.encode(), &key(WRITER)),
        &[f.signed_list()],
        &sign(&f.first(), OWNER),
        &[],
        None,
    );
    assert_eq!(result.err(), Some(Error::WrongSubject));
}
