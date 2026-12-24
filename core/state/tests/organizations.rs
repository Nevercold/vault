//! Test cases from section 9 of `spec/organizations.md`.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use ed25519_dalek::SigningKey;
use vault_state::*;

const ROOT: u8 = 100;
const NEW_ROOT: u8 = 101;
const OWNER: u8 = 1;
const SECOND_OWNER: u8 = 2;
const ADMIN: u8 = 3;
const MEMBER: u8 = 4;
const OTHER: u8 = 5;
const STRANGER: u8 = 6;
const SERVICE: u8 = 7;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn print(seed: u8) -> Hash {
    fingerprint(&key(seed).verifying_key().to_bytes())
}

fn person(seed: u8, role: OrgRole) -> OrgMember {
    OrgMember {
        user_id: [seed; 16],
        fingerprint: print(seed),
        role,
    }
}

fn sign_state(state: &OrgState, seed: u8) -> Signed {
    Signed::sign(Kind::OrgState, state.encode(), &key(seed))
}

fn approve(state: &OrgState, seed: u8) -> Signed {
    Signed::sign(
        Kind::OrgRootApproval,
        root_approval(&state.hash()),
        &key(seed),
    )
}

/// The state after `state`, with changes.
fn next(state: &OrgState, change: impl FnOnce(&mut OrgState)) -> OrgState {
    let mut next = OrgState {
        number: state.number + 1,
        previous: Some(state.hash()),
        ..state.clone()
    };
    change(&mut next);
    next.members.sort_by_key(|m| m.user_id);
    next
}

fn remove(state: &OrgState, seed: u8) -> OrgState {
    next(state, |s| s.members.retain(|m| m.user_id != [seed; 16]))
}

struct Fixture {
    genesis: OrgGenesis,
    owners_vault: Genesis,
    first: OrgState,
}

impl Fixture {
    fn new(random: u8) -> Self {
        let genesis = OrgGenesis {
            random: [random; 32],
            root: print(ROOT),
        };
        let owners_vault = Genesis {
            random: [8; 32],
            owner: print(OWNER),
            organization: Some(genesis.org_id()),
        };
        let first = OrgState {
            org_id: genesis.org_id(),
            number: 1,
            previous: None,
            root: print(ROOT),
            name: "Example".into(),
            recovery_key: vec![1; 1216],
            owners_vault: owners_vault.vault_id(),
            allow_export: true,
            sso: None,
            members: vec![
                person(OWNER, OrgRole::Owner),
                person(SECOND_OWNER, OrgRole::Owner),
                person(ADMIN, OrgRole::Admin),
                person(MEMBER, OrgRole::Member),
                person(OTHER, OrgRole::Member),
            ],
        };
        Fixture {
            genesis,
            owners_vault,
            first,
        }
    }

    fn try_open(
        &self,
        states: &[Signed],
        approvals: &[Signed],
        confirmed: Option<&Hash>,
    ) -> Result<Organization, Error> {
        let genesis = Signed::sign(Kind::OrgGenesis, self.genesis.encode(), &key(ROOT));
        Organization::open(
            &self.genesis.org_id(),
            &genesis,
            states,
            approvals,
            confirmed,
        )
    }

    fn open(&self) -> Organization {
        self.try_open(&[sign_state(&self.first, ROOT)], &[], None)
            .unwrap()
    }

    /// Whether `signer` may put `state` after the first one.
    fn advance(&self, state: &OrgState, signer: u8) -> Result<(), Error> {
        self.open().advance(&[sign_state(state, signer)], &[], None)
    }
}

const DENIED: Result<(), Error> = Err(Error::NotPermitted);

#[test]
fn admins_manage_ordinary_members() {
    let f = Fixture::new(7);
    let added = next(&f.first, |s| {
        s.members.push(person(STRANGER, OrgRole::Member));
    });
    for signer in [ROOT, OWNER, ADMIN] {
        assert_eq!(f.advance(&added, signer), Ok(()));
        assert_eq!(f.advance(&remove(&f.first, MEMBER), signer), Ok(()));
    }
    for signer in [MEMBER, STRANGER, NEW_ROOT] {
        assert_eq!(f.advance(&added, signer), DENIED);
    }
}

// Case 1
#[test]
fn admins_cannot_change_roles_or_settings() {
    let f = Fixture::new(7);
    let promoted = next(&f.first, |s| s.members[3].role = OrgRole::Admin);
    let demoted = next(&f.first, |s| s.members[0].role = OrgRole::Member);
    let renamed = next(&f.first, |s| s.name = "Other".into());
    let recovery = next(&f.first, |s| s.recovery_key = vec![2; 1216]);
    let vault = next(&f.first, |s| s.owners_vault = [1; 32]);
    let export = next(&f.first, |s| s.allow_export = false);
    let sso = next(&f.first, |s| {
        s.sso = Some(OrgSso {
            issuer: "https://id.example.org".into(),
            client_id: "vault".into(),
            hours: 24,
            key_server: None,
        });
    });
    let without_owner = remove(&f.first, SECOND_OWNER);
    for state in [
        promoted,
        demoted,
        renamed,
        recovery,
        sso,
        vault,
        export,
        without_owner,
    ] {
        assert_eq!(f.advance(&state, ROOT), Ok(()));
        assert_eq!(f.advance(&state, ADMIN), DENIED);
        assert_eq!(f.advance(&state, OWNER), DENIED);
    }
}

// Case 2
#[test]
fn members_can_only_leave() {
    let f = Fixture::new(7);
    assert_eq!(f.advance(&remove(&f.first, MEMBER), MEMBER), Ok(()));
    assert_eq!(f.advance(&remove(&f.first, ADMIN), ADMIN), Ok(()));
    assert_eq!(f.advance(&remove(&f.first, OTHER), MEMBER), DENIED);
    assert_eq!(f.advance(&remove(&f.first, OWNER), OWNER), DENIED);
    let promoted = next(&f.first, |s| s.members[3].role = OrgRole::Owner);
    assert_eq!(f.advance(&promoted, MEMBER), DENIED);
    let renamed = next(&f.first, |s| {
        s.members.remove(3);
        s.name = "Other".into();
    });
    assert_eq!(f.advance(&renamed, MEMBER), DENIED);
}

// Case 10
#[test]
fn confirmation_services_can_only_add_members() {
    let mut f = Fixture::new(7);
    f.first.members.push(person(SERVICE, OrgRole::Confirmer));
    let add = |role| next(&f.first, |s| s.members.push(person(STRANGER, role)));
    assert_eq!(f.advance(&add(OrgRole::Member), SERVICE), Ok(()));
    assert_eq!(f.advance(&add(OrgRole::Admin), SERVICE), DENIED);
    assert_eq!(f.advance(&add(OrgRole::Confirmer), SERVICE), DENIED);
    assert_eq!(f.advance(&add(OrgRole::Confirmer), ADMIN), DENIED);
    assert_eq!(f.advance(&add(OrgRole::Confirmer), ROOT), Ok(()));
    let replaced = next(&f.first, |s| s.members[3].fingerprint = print(STRANGER));
    let renamed = next(&add(OrgRole::Member), |s| s.name = "Other".into());
    let renamed = OrgState {
        number: 2,
        previous: Some(f.first.hash()),
        ..renamed
    };
    for state in [remove(&f.first, MEMBER), replaced, renamed] {
        assert_eq!(f.advance(&state, SERVICE), DENIED);
    }
    assert_eq!(f.advance(&remove(&f.first, SERVICE), ADMIN), DENIED);
    assert_eq!(f.advance(&remove(&f.first, SERVICE), SERVICE), Ok(()));

    let mut shared = Shared::team(&f);
    shared.push(&f.first, ADMIN, |members| {
        members.push(vault_member(SERVICE, Role::Read));
    });
    let result = shared.open(Some(&f.open()), ADMIN);
    assert_eq!(result.err(), Some(Error::InvalidMemberList));
}

// Case 3
#[test]
fn different_states_with_the_same_number_are_detected() {
    let f = Fixture::new(7);
    let mut organization = f.open();
    let (a, b) = (remove(&f.first, MEMBER), remove(&f.first, OTHER));
    let third = remove(&a, OTHER);
    let signed = [sign_state(&a, ADMIN), sign_state(&third, ADMIN)];
    organization.advance(&signed, &[], None).unwrap();
    // Known states may be sent again.
    organization.advance(&signed, &[], None).unwrap();
    for state in [b.clone(), remove(&b, MEMBER)] {
        let result = organization.advance(&[sign_state(&state, ROOT)], &[], None);
        assert_eq!(result, Err(Error::DivergedOrganization));
    }
    assert_eq!(organization.current(), &third);
    assert_eq!(organization.states().count(), 3);

    let result = f.open().advance(&signed[1..], &[], None);
    assert_eq!(result, Err(Error::MissingOrganizationState));
}

#[test]
fn states_have_to_be_in_order() {
    let f = Fixture::new(7);
    let second = remove(&f.first, MEMBER);
    let (first, signed) = (sign_state(&f.first, ROOT), sign_state(&second, ADMIN));
    for states in [
        vec![signed.clone(), first.clone()],
        vec![first.clone(), first],
        vec![signed.clone(), signed],
    ] {
        let result = f.open().advance(&states, &[], None);
        assert_eq!(result, Err(Error::DivergedOrganization));
    }

    // Also when they come from storage.
    let load = |states: &[&OrgState]| {
        let states = states.iter().map(|s| (*s).clone()).collect();
        let organization = Organization::from_trusted(f.genesis.clone(), states);
        organization.map(|o| o.current().number)
    };
    assert_eq!(load(&[&f.first, &second]), Ok(2));
    let other = next(&remove(&f.first, OTHER), |s| s.number = 2);
    for states in [
        &[&f.first, &second, &f.first][..],
        &[&second],
        &[&f.first, &f.first],
        &[&f.first, &other],
    ] {
        assert_eq!(load(states), Err(Error::DivergedOrganization));
    }
}

#[test]
fn a_failed_change_adopts_nothing() {
    let f = Fixture::new(7);
    let mut organization = f.open();
    let a = remove(&f.first, MEMBER);
    let bad = next(&a, |s| s.name = "Other".into());
    let result = organization.advance(&[sign_state(&a, ADMIN), sign_state(&bad, ADMIN)], &[], None);
    assert_eq!(result, DENIED);
    assert_eq!(organization.current(), &f.first);
}

// Case 4
#[test]
fn a_new_root_key_needs_most_owners() {
    let f = Fixture::new(7);
    let state = next(&f.first, |s| s.root = print(NEW_ROOT));
    let hash = state.hash();
    let advance = |signer, approvals: &[Signed], confirmed| {
        f.open()
            .advance(&[sign_state(&state, signer)], approvals, confirmed)
    };
    let both = [approve(&state, OWNER), approve(&state, SECOND_OWNER)];
    assert_eq!(advance(ROOT, &both, None), Ok(()));
    assert_eq!(advance(ROOT, &[], None), Err(Error::Unconfirmed));
    assert_eq!(advance(ROOT, &both[..1], None), Err(Error::Unconfirmed));
    let twice = [both[0].clone(), both[0].clone()];
    assert_eq!(advance(ROOT, &twice, None), Err(Error::Unconfirmed));
    let admin = [both[0].clone(), approve(&state, ADMIN)];
    assert_eq!(advance(ROOT, &admin, None), Err(Error::Unconfirmed));
    let other = [both[0].clone(), approve(&f.first, SECOND_OWNER)];
    assert_eq!(advance(ROOT, &other, None), Err(Error::Unconfirmed));
    assert_eq!(advance(OWNER, &both, None), DENIED);
    assert_eq!(advance(NEW_ROOT, &both, None), DENIED);

    assert_eq!(advance(ROOT, &[], Some(&hash)), Ok(()));
    assert_eq!(advance(NEW_ROOT, &[], Some(&hash)), Ok(()));
    assert_eq!(advance(OWNER, &[], Some(&hash)), DENIED);
    assert_eq!(advance(ROOT, &[], Some(&[1; 32])), Err(Error::Unconfirmed));
}

// Case 4
#[test]
fn former_owners_do_not_count() {
    let f = Fixture::new(7);
    let second = remove(&f.first, SECOND_OWNER);
    let third = next(&second, |s| s.root = print(NEW_ROOT));
    let states = [
        sign_state(&f.first, ROOT),
        sign_state(&second, ROOT),
        sign_state(&third, ROOT),
    ];
    let open = |approvals: &[Signed], confirmed: Option<Hash>| {
        f.try_open(&states, approvals, confirmed.as_ref()).err()
    };
    assert_eq!(
        open(&[approve(&third, SECOND_OWNER)], None),
        Some(Error::Unconfirmed)
    );
    assert_eq!(open(&[approve(&third, OWNER)], None), None);
    // A confirmed state only covers those before it.
    assert_eq!(open(&[], Some(second.hash())), Some(Error::Unconfirmed));
    assert_eq!(open(&[], Some(third.hash())), None);

    let fourth = next(&third, |s| s.name = "Other".into());
    let mut organization = f.try_open(&states, &[], Some(&third.hash())).unwrap();
    let old_root = organization.advance(&[sign_state(&fourth, ROOT)], &[], None);
    assert_eq!(old_root, DENIED);
    let new_root = organization.advance(&[sign_state(&fourth, NEW_ROOT)], &[], None);
    assert_eq!(new_root, Ok(()));
}

#[test]
fn invalid_states_are_rejected() {
    let f = Fixture::new(7);
    let changes: [fn(&mut OrgState); 8] = [
        |s| s.name.clear(),
        |s| s.name = "x".repeat(101),
        |s| s.recovery_key.truncate(32),
        |s| s.members.retain(|m| m.role != OrgRole::Owner),
        |s| s.members[3].fingerprint = s.members[4].fingerprint,
        |s| s.members[3].fingerprint = print(ROOT),
        |s| s.members.swap(0, 1),
        |s| s.members[1] = s.members[0].clone(),
    ];
    for change in changes {
        let mut state = f.first.clone();
        change(&mut state);
        let result = f.try_open(&[sign_state(&state, ROOT)], &[], None);
        assert_eq!(result.err(), Some(Error::InvalidOrganization));
    }
    let error = |state: &OrgState, signer| {
        f.try_open(&[sign_state(state, signer)], &[], None)
            .err()
            .unwrap()
    };
    assert_eq!(error(&f.first, OWNER), Error::NotPermitted);
    let second = remove(&f.first, MEMBER);
    assert_eq!(error(&second, ROOT), Error::MissingOrganizationState);
    let other = Fixture::new(9).first;
    assert_eq!(error(&other, ROOT), Error::WrongSubject);
}

/// A vault of an organization with its lists.
struct Shared {
    genesis: Genesis,
    lists: Vec<(MemberList, u8)>,
}

fn vault_member(seed: u8, role: Role) -> Member {
    Member {
        user_id: [seed; 16],
        fingerprint: print(seed),
        role,
    }
}

impl Shared {
    fn new(genesis: Genesis, state: &OrgState, members: Vec<Member>, signer: u8) -> Self {
        let list = MemberList {
            vault_id: genesis.vault_id(),
            number: 1,
            previous: None,
            members,
            organization: Some((state.number, state.hash())),
        };
        Shared {
            genesis,
            lists: vec![(list, signer)],
        }
    }

    /// Managed by the admin, with a member who may write.
    fn team(f: &Fixture) -> Self {
        let genesis = Genesis {
            random: [9; 32],
            owner: print(ADMIN),
            organization: Some(f.genesis.org_id()),
        };
        let members = vec![
            vault_member(OWNER, Role::Manage),
            vault_member(ADMIN, Role::Manage),
            vault_member(MEMBER, Role::Write),
        ];
        Shared::new(genesis, &f.first, members, ADMIN)
    }

    fn push(&mut self, state: &OrgState, signer: u8, change: impl FnOnce(&mut Vec<Member>)) {
        let last = &self.lists[self.lists.len() - 1].0;
        let mut list = MemberList {
            number: last.number + 1,
            previous: Some(last.hash()),
            organization: Some((state.number, state.hash())),
            ..last.clone()
        };
        change(&mut list.members);
        self.lists.push((list, signer));
    }

    fn signed_lists(&self) -> Vec<Signed> {
        self.lists
            .iter()
            .map(|(list, signer)| Signed::sign(Kind::MemberList, list.encode(), &key(*signer)))
            .collect()
    }

    fn manifest(&self, parent: Option<&Manifest>) -> Manifest {
        let list = &self.lists[self.lists.len() - 1].0;
        Manifest {
            vault_id: self.genesis.vault_id(),
            seq: parent.map_or(1, |p| p.seq + 1),
            key_epoch: 1,
            parents: parent.iter().map(|p| p.hash()).collect(),
            items_root: [0; 32],
            list_number: list.number,
            list_hash: list.hash(),
        }
    }

    fn open(&self, organization: Option<&Organization>, writer: u8) -> Result<Vault, Error> {
        let creator = (1..=6).find(|s| print(*s) == self.genesis.owner).unwrap();
        Vault::open(
            &self.genesis.vault_id(),
            &Signed::sign(Kind::VaultGenesis, self.genesis.encode(), &key(creator)),
            &self.signed_lists(),
            &sign_manifest(&self.manifest(None), writer),
            &[],
            organization,
        )
    }
}

fn sign_manifest(manifest: &Manifest, seed: u8) -> Signed {
    Signed::sign(Kind::Manifest, manifest.encode(), &key(seed))
}

#[test]
fn members_open_vaults_of_their_organization() {
    let f = Fixture::new(7);
    let organization = f.open();
    let shared = Shared::team(&f);
    let vault = shared.open(Some(&organization), MEMBER).unwrap();
    assert_eq!(vault.members(), &shared.lists[0].0);
    let genesis = Signed::sign(Kind::VaultGenesis, shared.genesis.encode(), &key(ADMIN));
    assert_eq!(
        Genesis::verify(&genesis, &shared.genesis.vault_id()),
        Ok(shared.genesis.clone())
    );
    assert_eq!(shared.open(None, MEMBER).err(), Some(Error::Organization));
}

// Case 5
#[test]
fn a_removed_admin_cannot_refer_to_an_old_state() {
    let f = Fixture::new(7);
    let mut organization = f.open();
    let mut shared = Shared::team(&f);
    let first = shared.manifest(None);
    let mut vault = shared.open(Some(&organization), ADMIN).unwrap();

    let second = next(&f.first, |s| s.members.retain(|m| m.role != OrgRole::Admin));
    organization
        .advance(&[sign_state(&second, ROOT)], &[], None)
        .unwrap();
    shared.push(&f.first, ADMIN, |members| {
        members.push(vault_member(OTHER, Role::Write));
    });
    let manifest = sign_manifest(&shared.manifest(Some(&first)), MEMBER);
    let result = vault.accept(&manifest, &[], &shared.signed_lists(), Some(&organization));
    assert_eq!(result, Err(Error::Unconfirmed));
    // A new device cannot tell what the admin signed before.
    let result = shared.open(Some(&organization), MEMBER);
    assert_eq!(result.err(), Some(Error::Unconfirmed));

    // The remaining manager confirms the list.
    shared.lists.pop();
    shared.push(&second, OWNER, |members| {
        members.retain(|m| m.fingerprint != print(ADMIN));
    });
    let manifest = sign_manifest(&shared.manifest(Some(&first)), OWNER);
    let result = vault.accept(&manifest, &[], &shared.signed_lists(), Some(&organization));
    assert_eq!(result, Ok(Outcome::Advanced));
    assert!(shared.open(Some(&organization), OWNER).is_ok());
}

// Case 6
#[test]
fn a_removed_member_cannot_write() {
    let f = Fixture::new(7);
    let mut organization = f.open();
    let shared = Shared::team(&f);
    let first = shared.manifest(None);
    let mut vault = shared.open(Some(&organization), OWNER).unwrap();
    let mut other = vault.clone();
    let manifest = sign_manifest(&shared.manifest(Some(&first)), MEMBER);
    let result = other.accept(&manifest, &[], &[], Some(&organization));
    assert_eq!(result, Ok(Outcome::Advanced));

    let second = remove(&f.first, MEMBER);
    organization
        .advance(&[sign_state(&second, ADMIN)], &[], None)
        .unwrap();
    let result = vault.accept(&manifest, &[], &[], Some(&organization));
    assert_eq!(result, Err(Error::Unconfirmed));
    let result = shared.open(Some(&organization), MEMBER);
    assert_eq!(result.err(), Some(Error::Unconfirmed));

    // What was accepted before stays, and others can go on from there.
    let result = other.accept(&manifest, &[], &[], Some(&organization));
    assert_eq!(result, Ok(Outcome::Unchanged));
    let head = other.manifest().unwrap().clone();
    let next = sign_manifest(&shared.manifest(Some(&head)), OWNER);
    let result = other.accept(&next, &[], &[], Some(&organization));
    assert_eq!(result, Ok(Outcome::Advanced));

    // A fork signed by them must not be merged.
    let mut fork = shared.manifest(Some(&first));
    fork.items_root = [1; 32];
    let result = other.accept(&sign_manifest(&fork, MEMBER), &[], &[], Some(&organization));
    let expected = Outcome::Fork {
        signer_may_write: false,
    };
    assert_eq!(result, Ok(expected));
}

// Case 7
#[test]
fn vault_members_have_to_match_the_organization() {
    let f = Fixture::new(7);
    let organization = f.open();
    let changes: [fn(&mut Vec<Member>); 6] = [
        |m| m.push(vault_member(STRANGER, Role::Read)),
        |m| m[2].role = Role::Manage,
        |m| m[2].fingerprint = print(STRANGER),
        |m| m[0].role = Role::Owner,
        |m| m.retain(|m| m.role != Role::Manage),
        |m| m.clear(),
    ];
    for change in changes {
        let mut shared = Shared::team(&f);
        shared.push(&f.first, ADMIN, change);
        let result = shared.open(Some(&organization), ADMIN);
        assert_eq!(result.err(), Some(Error::InvalidMemberList));
    }
    let mut shared = Shared::team(&f);
    shared.push(&f.first, MEMBER, |_| ());
    let result = shared.open(Some(&organization), ADMIN);
    assert_eq!(result.err(), Some(Error::NotPermitted));
}

#[test]
fn lists_refer_to_known_states_in_order() {
    let f = Fixture::new(7);
    let mut organization = f.open();
    let second = remove(&f.first, OTHER);
    let mut shared = Shared::team(&f);
    shared.push(&second, ADMIN, |_| ());
    let result = shared.open(Some(&organization), ADMIN);
    assert_eq!(result.err(), Some(Error::MissingOrganizationState));

    organization
        .advance(&[sign_state(&second, ADMIN)], &[], None)
        .unwrap();
    assert!(shared.open(Some(&organization), ADMIN).is_ok());
    shared.push(&f.first, ADMIN, |_| ());
    let result = shared.open(Some(&organization), ADMIN);
    assert_eq!(result.err(), Some(Error::InvalidMemberList));
    shared.lists.pop();
    let other = remove(&f.first, MEMBER);
    shared.push(&other, ADMIN, |_| ());
    let result = shared.open(Some(&organization), ADMIN);
    assert_eq!(result.err(), Some(Error::DivergedOrganization));
}

#[test]
fn the_root_key_recovers_a_vault_without_managers() {
    let f = Fixture::new(7);
    let mut organization = f.open();
    let genesis = Shared::team(&f).genesis;
    let members = vec![
        vault_member(ADMIN, Role::Manage),
        vault_member(MEMBER, Role::Write),
    ];
    let mut shared = Shared::new(genesis, &f.first, members, ADMIN);
    let second = next(&f.first, |s| s.members.retain(|m| m.role != OrgRole::Admin));
    organization
        .advance(&[sign_state(&second, ROOT)], &[], None)
        .unwrap();
    let take_over = |members: &mut Vec<Member>| members[0] = vault_member(OWNER, Role::Manage);
    shared.push(&second, ROOT, take_over);
    assert!(shared.open(Some(&organization), OWNER).is_ok());

    // Being an owner is not enough.
    shared.lists.pop();
    shared.push(&second, OWNER, take_over);
    let result = shared.open(Some(&organization), OWNER);
    assert_eq!(result.err(), Some(Error::NotPermitted));
}

// Case 8
#[test]
fn vaults_belong_to_one_organization() {
    let f = Fixture::new(7);
    let other = Fixture::new(9).open();
    let result = Shared::team(&f).open(Some(&other), ADMIN);
    assert_eq!(result.err(), Some(Error::WrongSubject));

    // A private vault cannot have the list of an organization.
    let mut shared = Shared::team(&f);
    shared.genesis.organization = None;
    shared.lists[0].0.vault_id = shared.genesis.vault_id();
    let result = shared.open(Some(&f.open()), ADMIN);
    assert!(result.is_err());
}

// Case 9
#[test]
fn only_owners_are_in_the_owners_vault() {
    let f = Fixture::new(7);
    let organization = f.open();
    let open = |members| {
        Shared::new(f.owners_vault.clone(), &f.first, members, OWNER)
            .open(Some(&organization), OWNER)
            .err()
    };
    let owners = vec![
        vault_member(OWNER, Role::Manage),
        vault_member(SECOND_OWNER, Role::Manage),
    ];
    assert_eq!(open(owners.clone()), None);
    let with_admin = [owners, vec![vault_member(ADMIN, Role::Read)]].concat();
    assert_eq!(open(with_admin), Some(Error::InvalidMemberList));
}
