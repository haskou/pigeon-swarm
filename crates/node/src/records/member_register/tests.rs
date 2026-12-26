// SPDX-License-Identifier: AGPL-3.0-only
//! What the owner may add to a private network and take out of it, with real accounts and
//! records: a refusal stores nothing but the device list of a member or its revocations, and
//! each change is whole.

use std::path::PathBuf;

use pigeon_crypto::{
    device::DeviceId, device_auth::DeviceAuthPublicKey, identity_records::device_list::DeviceSet,
    mothers,
};

use super::*;
use crate::records::{
    device_list::DeviceListStore as _,
    fixtures::{
        SEED_ALICE, SEED_BOB, SEED_CAROL, Signature, doc_with_bad_signature, new_key, set_of,
    },
    identity_doc::IdentityDocStore as _,
    probe::{FailedCommit, fail_the_next_commit, install_after_decision},
    verification_gate::roomy_gate_for_tests,
};

const NETWORK: &str = "n1";

struct Place {
    register: Arc<MemberRegister>,
    path: PathBuf,
    _folder: tempfile::TempDir,
}

fn register(path: &Path, most: usize) -> MemberRegister {
    let network = NetworkId::new(NETWORK.into()).unwrap();
    MemberRegister::open(path, network, most, roomy_gate_for_tests()).unwrap()
}

/// The file of a network that takes `most` accounts.
fn network_of(most: usize) -> Place {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("directory.db");
    Place {
        register: Arc::new(register(&path, most)),
        path,
        _folder: folder,
    }
}

impl Place {
    fn raw(&self) -> Connection {
        Connection::open(&self.path).unwrap()
    }

    /// How many rows each table has that a command writes.
    fn rows(&self) -> [i64; 4] {
        let raw = self.raw();
        [
            "admitted_identities",
            "identity_docs",
            "device_lists",
            "member_changes",
        ]
        .map(|table| {
            raw.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap()
        })
    }

    /// The stored bytes of the document and the list of every account.
    fn records(&self) -> Vec<Vec<u8>> {
        let raw = self.raw();
        let mut statement = raw
            .prepare("SELECT record FROM identity_docs UNION ALL SELECT record FROM device_lists")
            .unwrap();
        let records = statement.query_map([], |row| row.get(0)).unwrap();
        records.collect::<Result<_, _>>().unwrap()
    }
}

/// An account with one device.
struct Somebody {
    account: mothers::Account,
    key: DeviceAuthPublicKey,
}

impl Somebody {
    fn of(seed: &[u8; 64]) -> Self {
        Self {
            account: mothers::Account::of(seed),
            key: new_key(),
        }
    }

    fn id(&self) -> [u8; ACCOUNT_ID_BYTES] {
        self.account.account_id_bytes()
    }

    fn doc(&self, version: u64) -> Vec<u8> {
        self.account.doc(version, &["public", NETWORK])
    }

    fn list(&self, version: u64) -> Vec<u8> {
        self.account.device_list(version, &set_of(&self.key))
    }

    /// The set with the device revoked and another one in its place.
    fn revoked_set(&self) -> DeviceSet {
        let mut set = set_of(&self.key);
        set.revoke(&self.key).unwrap();
        set.add(DeviceId::new(2).unwrap(), new_key()).unwrap();
        set
    }
}

#[test]
fn an_added_account_holds_a_place_with_both_records_and_is_told_to_the_node() {
    let place = network_of(3);
    let alice = Somebody::of(SEED_ALICE);
    let (doc, list) = (alice.doc(1), alice.list(1));

    let added = place.register.add(&doc, &list).unwrap();

    assert_eq!(added, alice.id());
    assert_eq!(place.rows(), [1; 4]);
    assert_eq!(place.records(), [doc, list]);
    assert_eq!(
        member_changes::after(&place.raw(), 0).unwrap(),
        member_changes::News::Rows(vec![(1, alice.id())])
    );
}

/// Whether a refusal is the one that a case expects.
type Expected = fn(&MemberError) -> bool;

#[test]
fn each_refusal_says_why_and_stores_nothing() {
    let place = network_of(2);
    let (alice, bob, carol) = (
        Somebody::of(SEED_ALICE),
        Somebody::of(SEED_BOB),
        Somebody::of(SEED_CAROL),
    );
    let register = &place.register;
    register.add(&alice.doc(2), &alice.list(2)).unwrap();
    register
        .add(&bob.doc(2), &bob.account.device_list(2, &bob.revoked_set()))
        .unwrap();
    let before = (place.rows(), place.records());
    let elsewhere = alice.account.doc(3, &["public"]);
    let flipped_doc = doc_with_bad_signature(&alice.doc(3), Signature::Classical);
    let flipped_list = mothers::flipped_device_list(&alice.list(3), Signature::PostQuantum);
    let another = |version| alice.account.device_list(version, &set_of(&new_key()));
    let cases: [(&str, Vec<u8>, Vec<u8>, Expected); 11] = [
        ("two accounts", alice.doc(3), bob.list(3), |error| {
            matches!(error, MemberError::TwoAccounts)
        }),
        ("not listed", elsewhere, alice.list(3), |error| {
            matches!(error, MemberError::NetworkNotListed)
        }),
        ("a full network", carol.doc(1), carol.list(1), |error| {
            matches!(error, MemberError::Full { most: 2 })
        }),
        ("no document", b"x".to_vec(), alice.list(3), |error| {
            matches!(error, MemberError::Document(_))
        }),
        ("a forged document", flipped_doc, alice.list(3), |error| {
            matches!(error, MemberError::Document(_))
        }),
        ("no list", alice.doc(3), b"x".to_vec(), |error| {
            matches!(error, MemberError::DeviceList(_))
        }),
        (
            "a forged list",
            alice.doc(3),
            flipped_list.clone(),
            |error| matches!(error, MemberError::DeviceList(_)),
        ),
        ("an older document", alice.doc(1), alice.list(1), |error| {
            matches!(error, MemberError::StaleDocument { current: 2 })
        }),
        ("both", alice.doc(1), flipped_list, |error| {
            matches!(error, MemberError::StaleDocument { current: 2 })
        }),
        ("an older list", alice.doc(3), another(1), |error| {
            matches!(error, MemberError::StaleDeviceList { current: 2 })
        }),
        ("a revoked device", bob.doc(3), bob.list(3), |error| {
            matches!(error, MemberError::RevokedDevice)
        }),
    ];
    for (name, doc, list, expected) in cases {
        let error = register.add(&doc, &list).expect_err(name);
        assert!(expected(&error), "{name}: {error:?}");
        assert_eq!((place.rows(), place.records()), before, "{name}");
    }
}

/// Alice has the devices 1 and 2 at version 2, and revoked another one. Two refused lists
/// revoke the device 2: an older one, and a later one that brings the revoked one back.
#[test]
fn a_refused_list_of_a_member_still_leaves_its_revocations() {
    let device = |id| DeviceId::new(id).unwrap();
    let [first, second, revoked] = [new_key(), new_key(), new_key()];
    let without_second = |with_revoked: bool| {
        let mut set = DeviceSet::new();
        set.add(device(1), first).unwrap();
        set.add(device(2), second).unwrap();
        set.revoke(&second).unwrap();
        if with_revoked {
            set.add(device(3), revoked).unwrap();
        }
        set
    };
    let cases: [(&str, u64, DeviceSet, Expected); 2] = [
        ("older", 1, without_second(false), |error| {
            matches!(error, MemberError::StaleDeviceList { current: 2 })
        }),
        ("a conflict", 3, without_second(true), |error| {
            matches!(error, MemberError::RevokedDevice)
        }),
    ];
    for (name, version, set, expected) in cases {
        let place = network_of(1);
        let alice = Somebody::of(SEED_ALICE);
        let mut devices = DeviceSet::new();
        devices.add(device(3), revoked).unwrap();
        devices.revoke(&revoked).unwrap();
        devices.add(device(1), first).unwrap();
        devices.add(device(2), second).unwrap();
        let stored = [alice.doc(2), alice.account.device_list(2, &devices)];
        place.register.add(&stored[0], &stored[1]).unwrap();
        let (doc, list) = (alice.doc(3), alice.account.device_list(version, &set));

        let refused = place.register.add(&doc, &list).expect_err(name);

        let MemberError::RevocationsTaken(reason) = refused else {
            panic!("{name}: {refused:?}");
        };
        assert!(expected(&reason), "{name}: {reason:?}");
        assert_eq!(place.register.list().unwrap()[0].active_devices, 1);
        assert_eq!(place.records(), stored, "{name}");
        assert_eq!(place.rows(), [1, 1, 1, 2], "{name}: told to the node");

        let again = place.register.add(&doc, &list).expect_err(name);
        assert!(expected(&again), "{name}: nothing new, {again:?}");
        assert_eq!(place.rows(), [1, 1, 1, 2], "{name}");
    }
}

/// Alice with the devices 1 and 2, both in her list, and her later list that revokes the
/// device 2.
fn alice_with_two() -> (Somebody, DeviceSet, DeviceSet) {
    let alice = Somebody::of(SEED_ALICE);
    let second = new_key();
    let mut both = set_of(&alice.key);
    both.add(DeviceId::new(2).unwrap(), second).unwrap();
    let mut revoking = both.clone();
    revoking.revoke(&second).unwrap();
    (alice, both, revoking)
}

/// Another device published a later document, so the one in the file is older. The list is
/// judged by the stored one, as a publish judges it.
#[test]
fn the_list_beside_an_older_document_of_a_member_is_taken() {
    let (alice, both, revoking) = alice_with_two();
    let list = |version, set| alice.account.device_list(version, set);
    let older = MemberError::StaleDocument { current: 4 }.to_string();
    let place = network_of(1);
    let stored = [alice.doc(4), list(4, &both)];
    place.register.add(&stored[0], &stored[1]).unwrap();
    let active = || place.register.list().unwrap()[0].active_devices;

    let nothing_new = place.register.add(&alice.doc(3), &stored[1]).unwrap_err();
    assert_eq!(nothing_new.to_string(), older);
    let nothing_new = place.register.add(&alice.doc(3), &list(3, &both));
    assert_eq!(nothing_new.unwrap_err().to_string(), older);
    assert_eq!((place.rows(), active()), ([1; 4], 2));

    let refused = place.register.add(&alice.doc(3), &list(3, &revoking));
    let Err(MemberError::RevocationsTaken(reason)) = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(reason.to_string(), older);
    assert_eq!(place.records(), stored, "the served list stays");
    assert_eq!((place.rows(), active()), ([1, 1, 1, 2], 1));

    let place = network_of(1);
    place.register.add(&stored[0], &stored[1]).unwrap();
    let later = list(5, &revoking);
    let refused = place.register.add(&alice.doc(3), &later);
    let Err(MemberError::ListTaken(reason)) = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(reason.to_string(), older);
    let [document, _] = stored;
    assert_eq!(place.records(), [document, later]);
    assert_eq!(place.rows(), [1, 1, 1, 2]);
    assert_eq!(place.register.list().unwrap()[0].active_devices, 1);
}

#[test]
fn the_list_beside_an_older_document_of_an_account_without_a_place_is_not_taken() {
    let (alice, both, revoking) = alice_with_two();
    let place = network_of(1);
    let stored = [alice.doc(4), alice.account.device_list(4, &both)];
    let docs = SqliteIdentityDocStore::open(&place.path, roomy_gate_for_tests()).unwrap();
    let _ = docs.publish(&stored[0]).unwrap();
    let _ = place.register.lists.publish(&stored[1]).unwrap();
    let later = alice.account.device_list(5, &revoking);

    let refused = place.register.add(&alice.doc(3), &later);

    assert!(
        matches!(refused, Err(MemberError::StaleDocument { current: 4 })),
        "{refused:?}"
    );
    assert_eq!(
        (place.rows(), place.records()),
        ([0, 1, 1, 0], stored.into())
    );
}

/// The records of the account are there by replication.
#[test]
fn a_refused_list_of_an_account_without_a_place_leaves_nothing() {
    let place = network_of(1);
    let alice = Somebody::of(SEED_ALICE);
    let docs = SqliteIdentityDocStore::open(&place.path, roomy_gate_for_tests()).unwrap();
    let _ = docs.publish(&alice.doc(2)).unwrap();
    let _ = place.register.lists.publish(&alice.list(2)).unwrap();
    let before = place.records();
    let revoking = alice.account.device_list(1, &alice.revoked_set());

    let refused = place.register.add(&alice.doc(3), &revoking);

    assert!(
        matches!(refused, Err(MemberError::StaleDeviceList { current: 2 })),
        "{refused:?}"
    );
    assert_eq!((place.rows(), place.records()), ([0, 1, 1, 0], before));
    let active = active_devices_in(&place.raw(), &alice.id()).unwrap();
    assert_eq!(active.len(), 1);
}

#[test]
fn a_record_below_the_stored_format_is_refused() {
    for table in ["identity_docs", "device_lists"] {
        let place = network_of(2);
        let alice = Somebody::of(SEED_ALICE);
        let (doc, list) = (alice.doc(1), alice.list(1));
        place.register.add(&doc, &list).unwrap();
        place
            .raw()
            .execute(&format!("UPDATE {table} SET format = 3"), [])
            .unwrap();
        let error = place.register.add(&alice.doc(2), &alice.list(2));
        assert!(matches!(error, Err(MemberError::OlderFormat)), "{table}");
        assert_eq!(place.records(), [doc, list], "{table}");
    }
}

/// Bob decided while the last place was free; before he has the write lock, Alice takes
/// it.
#[test]
fn two_adds_at_the_last_place_give_it_to_one() {
    let place = network_of(1);
    let (alice, bob) = (Somebody::of(SEED_ALICE), Somebody::of(SEED_BOB));
    let other = register(&place.path, 1);
    let first = alice.id();
    let hook = install_after_decision(move || {
        other.add(&alice.doc(1), &alice.list(1)).unwrap();
    });

    let refused = place.register.add(&bob.doc(1), &bob.list(1)).unwrap_err();
    drop(hook);

    assert_eq!(
        refused.to_string(),
        "the network is full: it holds 1 accounts"
    );
    let left: Vec<_> = place.register.list().unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].account_id, first);
    assert_eq!(place.rows(), [1; 4]);
}

/// The decision was made on rows that another write replaced before the lock: it is made
/// again.
#[test]
fn an_add_that_was_overtaken_is_decided_again() {
    let place = network_of(1);
    let alice = Somebody::of(SEED_ALICE);
    let other = register(&place.path, 1);
    let later = [alice.doc(5), alice.list(5)];
    let [doc, list] = later.clone();
    let hook = install_after_decision(move || {
        other.add(&doc, &list).unwrap();
    });

    let refused = place.register.add(&alice.doc(2), &alice.list(2));
    drop(hook);

    assert!(
        matches!(refused, Err(MemberError::StaleDocument { current: 5 })),
        "{refused:?}"
    );
    assert_eq!(place.records(), later);
}

#[test]
fn an_add_that_does_not_commit_leaves_no_half_member() {
    let place = network_of(1);
    let alice = Somebody::of(SEED_ALICE);
    fail_the_next_commit(FailedCommit::RolledBack);
    place
        .register
        .add(&alice.doc(1), &alice.list(1))
        .unwrap_err();
    assert_eq!(place.rows(), [0; 4]);
    place.register.add(&alice.doc(1), &alice.list(1)).unwrap();
}

/// The records came without a place, by replication: the account is in the network only
/// when the owner adds it, also with the same records.
#[test]
fn an_account_whose_records_are_there_enters_with_the_same_records() {
    let place = network_of(1);
    let alice = Somebody::of(SEED_ALICE);
    let (doc, list) = (alice.doc(1), alice.list(1));
    let docs = SqliteIdentityDocStore::open(&place.path, roomy_gate_for_tests()).unwrap();
    let _ = docs.publish(&doc).unwrap();
    assert_eq!(place.register.list().unwrap(), []);

    for changes in [1, 2] {
        place.register.add(&doc, &list).unwrap();
        assert_eq!(place.rows(), [1, 1, 1, changes]);
    }
}

#[test]
fn a_member_gets_later_records_also_when_the_network_is_full() {
    let place = network_of(1);
    let alice = Somebody::of(SEED_ALICE);
    let (first, second) = (alice.list(1), alice.list(2));
    let doc = alice.doc(2);
    place.register.add(&alice.doc(1), &first).unwrap();
    for list in [first, second] {
        place.register.add(&doc, &list).unwrap();
        assert_eq!(place.records(), [doc.clone(), list]);
    }
    assert_eq!(place.rows(), [1, 1, 1, 3]);
}

#[test]
fn the_list_shows_who_left_and_the_active_devices_and_a_removal_frees_the_place() {
    let place = network_of(2);
    let (alice, bob, carol) = (
        Somebody::of(SEED_ALICE),
        Somebody::of(SEED_BOB),
        Somebody::of(SEED_CAROL),
    );
    let mut three = alice.revoked_set();
    three.add(DeviceId::new(3).unwrap(), new_key()).unwrap();
    place
        .register
        .add(&alice.doc(1), &alice.account.device_list(1, &three))
        .unwrap();
    place.register.add(&bob.doc(1), &bob.list(1)).unwrap();
    // Bob leaves by a document of his own.
    let docs = SqliteIdentityDocStore::open(&place.path, roomy_gate_for_tests()).unwrap();
    let _ = docs.publish(&bob.account.doc(2, &["public"])).unwrap();

    let mut expected = vec![
        Member {
            account_id: alice.id(),
            lists_network: true,
            active_devices: 2,
        },
        Member {
            account_id: bob.id(),
            lists_network: false,
            active_devices: 1,
        },
    ];
    expected.sort_by_key(|member| member.account_id);
    assert_eq!(place.register.list().unwrap(), expected);
    let refused = place.register.add(&carol.doc(1), &carol.list(1));
    assert!(matches!(refused, Err(MemberError::Full { most: 2 })));

    place.register.remove(&bob.id()).unwrap();

    assert_eq!(place.rows(), [1, 1, 1, 3]);
    assert_eq!(
        member_changes::after(&place.raw(), 2).unwrap(),
        member_changes::News::Rows(vec![(3, bob.id())])
    );
    place.register.add(&carol.doc(1), &carol.list(1)).unwrap();
}

#[test]
fn a_removal_of_an_unknown_account_changes_nothing() {
    let place = network_of(2);
    let alice = Somebody::of(SEED_ALICE);
    place.register.add(&alice.doc(1), &alice.list(1)).unwrap();

    let refused = place.register.remove(&Somebody::of(SEED_BOB).id());

    assert!(matches!(refused, Err(MemberError::UnknownAccount)));
    assert_eq!(place.rows(), [1; 4]);
}

/// A place without a record, and records without a place: either is taken out.
#[test]
fn a_removal_takes_what_there_is_of_an_account() {
    let place = network_of(2);
    let alice = Somebody::of(SEED_ALICE);
    place
        .raw()
        .execute(
            "INSERT INTO admitted_identities (account_id) VALUES (?1)",
            [alice.id().as_slice()],
        )
        .unwrap();
    place.register.remove(&alice.id()).unwrap();
    assert_eq!(place.rows(), [0, 0, 0, 1]);

    let docs = SqliteIdentityDocStore::open(&place.path, roomy_gate_for_tests()).unwrap();
    let _ = docs.publish(&alice.doc(1)).unwrap();
    place.register.remove(&alice.id()).unwrap();
    assert_eq!(place.rows(), [0, 0, 0, 2]);
}

/// Neither the path of the file nor an account is in what a log could print of it.
#[test]
fn debug_of_the_register_prints_only_its_name() {
    let place = network_of(1);

    assert_eq!(format!("{:?}", place.register), "MemberRegister { .. }");
}
