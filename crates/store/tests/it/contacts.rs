// SPDX-License-Identifier: AGPL-3.0-only
//! The contacts of a profile in the `SQLCipher` database (PS-446): a contact
//! loads back after a restart, a newer record replaces it in one
//! compare-and-swap, and an older record, another record at an equal version, a
//! changed pin or a stale read cannot replace it.
//!
//! The database, the root key and the accounts' identity keys are real
//! (Argon2id at 256 MiB, a `SQLCipher` file). The signed record bytes are
//! opaque to the store, which verifies nothing, so the tests use plain bytes
//! for them; the verification of real signed records is in `pigeon-sdk`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::time::Duration;

use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_crypto::identity_pq::{IdentityPqPublicKey, PQ_PUBLIC_KEY_LEN};
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::kdf::UnlockBudget;
use pigeon_crypto::local_protection::database_key::{
    DatabaseKey, WrappedDatabaseKey, create_database_key, open_database_key,
};
use pigeon_crypto::local_protection::{
    PasswordRule, RootKey, UnlockEnvironment, UpgradeGate, create_password_only,
};
use pigeon_crypto::password::Password;
use pigeon_crypto::seed::Seed;
use pigeon_platform::memory::{MemInfo, MemoryProbe};
use pigeon_platform::monotonic::ManualMonotonicClock;
use pigeon_store::contacts::{
    self, ContactRecord, MAX_REVOKED_KEYS, MAX_SIGNED_RECORD_BYTES, RevokedKey, SignedRecord, load,
    replace,
};
use pigeon_store::database::Database;
use pigeon_store::error::{ContactError, StoreError};

const ALICE_SEED: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const BOB_SEED: &[u8] = b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98";

struct UnknownMemory;

impl MemoryProbe for UnknownMemory {
    fn read(&self) -> Option<MemInfo> {
        None
    }
}

/// A profile database on disk with its keys, so it can be reopened.
struct Profile {
    _directory: tempfile::TempDir,
    path: PathBuf,
    root_key: RootKey,
    wrapped: WrappedDatabaseKey,
    database: Database,
}

impl Profile {
    fn new() -> Self {
        let password = Password::for_set("contacts test password").unwrap();
        let (memory, clock, gate) = (
            UnknownMemory,
            ManualMonotonicClock::stepping(Duration::from_millis(1)),
            UpgradeGate::new(),
        );
        let environment = UnlockEnvironment {
            password_rule: PasswordRule::Optional,
            memory: &memory,
            clock: &clock,
            budget: UnlockBudget::DEFAULT,
            upgrade_gate: &gate,
            kdf_cost: pigeon_crypto::kdf::cost::test_cost::policy(),
        };
        let (root_key, _) = create_password_only(&password, &environment).unwrap();
        let (database_key, wrapped): (DatabaseKey, WrappedDatabaseKey) =
            create_database_key(&root_key).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let database = Database::create(&path, &database_key).unwrap();
        Self {
            _directory: directory,
            path,
            root_key,
            wrapped,
            database,
        }
    }

    /// A second handle on the same file, as another process has it.
    fn second_handle(&self) -> Database {
        open(&self.path, &self.root_key, &self.wrapped)
    }

    /// Closes and reopens the database the way a restart does.
    fn restart(&mut self) {
        self.database = open(&self.path, &self.root_key, &self.wrapped);
    }
}

fn open(path: &Path, root_key: &RootKey, wrapped: &WrappedDatabaseKey) -> Database {
    let key = open_database_key(root_key, wrapped).unwrap();
    Database::open(path, &key).unwrap()
}

/// The account of `seed` and the ML-DSA-87 key a contact of it is pinned to,
/// from the product signer over its two keys.
fn account_of(seed: &[u8]) -> (AccountId, IdentityPqPublicKey) {
    let seed = Seed::from_provisioning(seed).unwrap();
    let (identity, identity_pq) = (seed.identity().unwrap(), seed.identity_pq().unwrap());
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let keys = signer.keys();
    (*keys.account_id(), keys.identity_pq_public_key().clone())
}

fn signed(version: u64, bytes: &[u8]) -> SignedRecord {
    SignedRecord::new(version, bytes.to_vec()).unwrap()
}

fn contact(pin: &IdentityPqPublicKey, doc: (u64, &[u8]), list: (u64, &[u8])) -> ContactRecord {
    ContactRecord::new(pin.clone(), signed(doc.0, doc.1), signed(list.0, list.1))
}

fn stored(database: &Database, account_id: &AccountId) -> ContactRecord {
    load(database, account_id).unwrap().expect("a contact")
}

fn assert_holds(
    database: &Database,
    account_id: &AccountId,
    doc: (u64, &[u8]),
    list: (u64, &[u8]),
) {
    let held = stored(database, account_id);
    assert_eq!(held.identity_doc().version(), doc.0);
    assert_eq!(held.identity_doc().bytes(), doc.1);
    assert_eq!(held.device_list().version(), list.0);
    assert_eq!(held.device_list().bytes(), list.1);
}

#[test]
fn a_profile_with_no_contact_loads_none() {
    let profile = Profile::new();
    let (alice, _) = account_of(ALICE_SEED);
    assert!(load(&profile.database, &alice).unwrap().is_none());
}

#[test]
fn a_contact_loads_back_after_a_restart() {
    let mut profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    replace(
        &profile.database,
        &alice,
        None,
        &contact(&pin, (2, b"doc v2"), (4, b"list v4")),
    )
    .unwrap();

    profile.restart();

    assert_holds(&profile.database, &alice, (2, b"doc v2"), (4, b"list v4"));
    assert_eq!(
        stored(&profile.database, &alice).identity_pq().as_bytes(),
        pin.as_bytes()
    );
}

#[test]
fn contacts_of_two_accounts_are_kept_apart() {
    let profile = Profile::new();
    let ((alice, alice_pin), (bob, bob_pin)) = (account_of(ALICE_SEED), account_of(BOB_SEED));
    replace(
        &profile.database,
        &alice,
        None,
        &contact(&alice_pin, (1, b"alice doc"), (1, b"alice list")),
    )
    .unwrap();
    replace(
        &profile.database,
        &bob,
        None,
        &contact(&bob_pin, (7, b"bob doc"), (9, b"bob list")),
    )
    .unwrap();

    assert_holds(
        &profile.database,
        &alice,
        (1, b"alice doc"),
        (1, b"alice list"),
    );
    assert_holds(&profile.database, &bob, (7, b"bob doc"), (9, b"bob list"));
}

#[test]
fn a_newer_contact_replaces_the_stored_one_whole() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let first = contact(&pin, (1, b"doc v1"), (1, b"list v1"));
    replace(&profile.database, &alice, None, &first).unwrap();

    replace(
        &profile.database,
        &alice,
        Some(&first),
        &contact(&pin, (2, b"doc v2"), (3, b"list v3")),
    )
    .unwrap();

    assert_holds(&profile.database, &alice, (2, b"doc v2"), (3, b"list v3"));
}

#[test]
fn one_record_may_move_forward_while_the_other_stays() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let first = contact(&pin, (1, b"doc v1"), (1, b"list v1"));
    replace(&profile.database, &alice, None, &first).unwrap();

    replace(
        &profile.database,
        &alice,
        Some(&first),
        &contact(&pin, (1, b"doc v1"), (2, b"list v2")),
    )
    .unwrap();

    assert_holds(&profile.database, &alice, (1, b"doc v1"), (2, b"list v2"));
}

#[test]
fn the_same_contact_again_is_accepted() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let first = contact(&pin, (2, b"doc"), (2, b"list"));
    replace(&profile.database, &alice, None, &first).unwrap();

    replace(&profile.database, &alice, Some(&first), &first).unwrap();

    assert_holds(&profile.database, &alice, (2, b"doc"), (2, b"list"));
}

#[test]
fn an_older_contact_is_refused_and_the_stored_one_stays() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let held = contact(&pin, (5, b"doc v5"), (5, b"list v5"));
    replace(&profile.database, &alice, None, &held).unwrap();

    for older in [
        contact(&pin, (4, b"doc v4"), (5, b"list v5")),
        contact(&pin, (5, b"doc v5"), (4, b"list v4")),
        contact(&pin, (6, b"doc v6"), (4, b"list v4")),
    ] {
        assert_eq!(
            replace(&profile.database, &alice, Some(&held), &older),
            Err(StoreError::Contact(ContactError::ContactNotNewer))
        );
    }

    assert_holds(&profile.database, &alice, (5, b"doc v5"), (5, b"list v5"));
}

#[test]
fn another_record_at_an_equal_version_is_refused() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let held = contact(&pin, (5, b"doc v5"), (5, b"list v5"));
    replace(&profile.database, &alice, None, &held).unwrap();

    for other in [
        contact(&pin, (5, b"another doc v5"), (5, b"list v5")),
        contact(&pin, (5, b"doc v5"), (5, b"another list v5")),
        contact(&pin, (6, b"doc v6"), (5, b"another list v5")),
    ] {
        assert_eq!(
            replace(&profile.database, &alice, Some(&held), &other),
            Err(StoreError::Contact(ContactError::ContactNotNewer))
        );
    }

    assert_holds(&profile.database, &alice, (5, b"doc v5"), (5, b"list v5"));
}

#[test]
fn a_contact_pinned_to_another_key_is_refused() {
    let profile = Profile::new();
    let ((alice, alice_pin), (_, bob_pin)) = (account_of(ALICE_SEED), account_of(BOB_SEED));
    let held = contact(&alice_pin, (1, b"doc"), (1, b"list"));
    replace(&profile.database, &alice, None, &held).unwrap();

    assert_eq!(
        replace(
            &profile.database,
            &alice,
            Some(&held),
            &contact(&bob_pin, (2, b"doc v2"), (2, b"list v2")),
        ),
        Err(StoreError::Contact(ContactError::ContactPinChanged))
    );

    assert_eq!(
        stored(&profile.database, &alice).identity_pq().as_bytes(),
        alice_pin.as_bytes()
    );
}

#[test]
fn a_stale_read_cannot_overwrite_a_newer_write_of_another_handle() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let first = contact(&pin, (1, b"doc v1"), (1, b"list v1"));
    replace(&profile.database, &alice, None, &first).unwrap();
    // Both handles read version 1; the other one writes version 3 first.
    let other = profile.second_handle();
    replace(
        &other,
        &alice,
        Some(&first),
        &contact(&pin, (3, b"doc v3"), (3, b"list v3")),
    )
    .unwrap();

    // The first handle still holds version 1 and offers version 2, which is
    // newer than what it read but older than what is stored.
    let outcome = replace(
        &profile.database,
        &alice,
        Some(&first),
        &contact(&pin, (2, b"doc v2"), (2, b"list v2")),
    );

    assert_eq!(
        outcome,
        Err(StoreError::Contact(ContactError::ContactChanged))
    );
    assert_holds(&profile.database, &alice, (3, b"doc v3"), (3, b"list v3"));
}

#[test]
fn of_two_writers_that_read_the_same_contact_only_the_first_wins() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let first = contact(&pin, (1, b"doc v1"), (1, b"list v1"));
    replace(&profile.database, &alice, None, &first).unwrap();
    let other = profile.second_handle();

    replace(
        &profile.database,
        &alice,
        Some(&first),
        &contact(&pin, (2, b"doc v2"), (2, b"list v2")),
    )
    .unwrap();
    let late = replace(
        &other,
        &alice,
        Some(&first),
        &contact(&pin, (2, b"another doc v2"), (2, b"list v2")),
    );

    assert_eq!(late, Err(StoreError::Contact(ContactError::ContactChanged)));
    assert_holds(&profile.database, &alice, (2, b"doc v2"), (2, b"list v2"));
}

#[test]
fn a_first_write_does_not_replace_a_contact_that_appeared_meanwhile() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let other = profile.second_handle();
    replace(
        &other,
        &alice,
        None,
        &contact(&pin, (4, b"doc v4"), (4, b"list v4")),
    )
    .unwrap();

    let outcome = replace(
        &profile.database,
        &alice,
        None,
        &contact(&pin, (1, b"doc v1"), (1, b"list v1")),
    );

    assert_eq!(
        outcome,
        Err(StoreError::Contact(ContactError::ContactChanged))
    );
    assert_holds(&profile.database, &alice, (4, b"doc v4"), (4, b"list v4"));
}

#[test]
fn a_write_that_expects_a_contact_does_not_create_one() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let phantom = contact(&pin, (1, b"doc"), (1, b"list"));

    let outcome = replace(
        &profile.database,
        &alice,
        Some(&phantom),
        &contact(&pin, (2, b"doc v2"), (2, b"list v2")),
    );

    assert_eq!(
        outcome,
        Err(StoreError::Contact(ContactError::ContactChanged))
    );
    assert!(load(&profile.database, &alice).unwrap().is_none());
}

/// The name of a contact record, as the store writes it.
fn record_name(account_id: &AccountId) -> String {
    let mut hex = String::new();
    for byte in account_id.as_bytes() {
        hex.push(char::from(b"0123456789abcdef"[usize::from(byte >> 4)]));
        hex.push(char::from(b"0123456789abcdef"[usize::from(byte & 0x0F)]));
    }
    format!("contact.v1.{hex}")
}

/// An edit of the bytes of a stored record.
type Edit = fn(&mut Vec<u8>);

fn edited(profile: &Profile, account_id: &AccountId, edit: impl FnOnce(&mut Vec<u8>)) {
    let name = record_name(account_id);
    let mut record = profile.database.get(&name).unwrap().unwrap().to_vec();
    edit(&mut record);
    profile.database.put(&name, &record).unwrap();
}

#[test]
fn a_record_that_is_not_what_the_store_writes_is_malformed() {
    let (alice, pin) = account_of(ALICE_SEED);
    let edits: [(&str, Edit); 7] = [
        ("unknown format", |record| record[0] = 5),
        ("format 2 on a format 1 body", |record| record[0] = 2),
        ("format 3 on a format 1 body", |record| record[0] = 3),
        ("truncated", |record| {
            record.pop();
        }),
        ("trailing byte", |record| record.push(0)),
        ("empty", Vec::clear),
        ("record length over the cap", |record| {
            let length_at = 1 + 8 + 8 + PQ_PUBLIC_KEY_LEN;
            record[length_at..length_at + 4].copy_from_slice(
                &u32::try_from(MAX_SIGNED_RECORD_BYTES + 1)
                    .unwrap()
                    .to_be_bytes(),
            );
        }),
    ];
    for (what, edit) in edits {
        let profile = Profile::new();
        replace(
            &profile.database,
            &alice,
            None,
            &contact(&pin, (1, b"doc"), (1, b"list")),
        )
        .unwrap();
        edited(&profile, &alice, edit);

        assert_eq!(
            load(&profile.database, &alice).err(),
            Some(StoreError::Contact(ContactError::ContactMalformed)),
            "{what}"
        );
    }
}

#[test]
fn a_malformed_stored_record_is_not_replaced() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let held = contact(&pin, (1, b"doc"), (1, b"list"));
    replace(&profile.database, &alice, None, &held).unwrap();
    edited(&profile, &alice, |record| record.push(0));
    let damaged = profile
        .database
        .get(&record_name(&alice))
        .unwrap()
        .unwrap()
        .to_vec();

    let outcome = replace(
        &profile.database,
        &alice,
        Some(&held),
        &contact(&pin, (2, b"doc v2"), (2, b"list v2")),
    );

    assert_eq!(
        outcome,
        Err(StoreError::Contact(ContactError::ContactChanged))
    );
    assert_eq!(
        profile
            .database
            .get(&record_name(&alice))
            .unwrap()
            .unwrap()
            .to_vec(),
        damaged
    );
}

#[test]
fn an_empty_signed_record_cannot_be_built() {
    assert_eq!(
        contacts::SignedRecord::new(1, Vec::new()).err(),
        Some(StoreError::Contact(ContactError::ContactMalformed))
    );
}

// Revoked keys (PS-464)

fn revoked_key(id: u8) -> RevokedKey {
    (
        DeviceId::new(id).unwrap(),
        DeviceAuthKey::generate_for_tests()
            .unwrap()
            .public_key()
            .unwrap(),
    )
}

fn with_revoked(record: ContactRecord, keys: &[RevokedKey]) -> ContactRecord {
    record.with_revoked_keys(keys.to_vec()).unwrap()
}

/// The format byte of the stored record.
fn stored_format(profile: &Profile, account_id: &AccountId) -> u8 {
    profile
        .database
        .get(&record_name(account_id))
        .unwrap()
        .unwrap()[0]
}

#[test]
fn revoked_keys_load_back_after_a_restart() {
    let mut profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let keys = [revoked_key(2), revoked_key(3)];
    let held = with_revoked(contact(&pin, (2, b"doc v2"), (6, b"list v6")), &keys);
    replace(&profile.database, &alice, None, &held).unwrap();

    profile.restart();

    let loaded = stored(&profile.database, &alice);
    assert!(loaded == held);
    assert_eq!(loaded.revoked_keys().len(), 2);
    assert!(keys.iter().all(|key| loaded.revoked_keys().contains(key)));
    assert_eq!(stored_format(&profile, &alice), 3);
}

#[test]
fn a_contact_with_no_revoked_key_is_stored_as_format_one() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    replace(
        &profile.database,
        &alice,
        None,
        &contact(&pin, (1, b"doc"), (6, b"list v6")),
    )
    .unwrap();

    assert_eq!(stored_format(&profile, &alice), 1);
}

#[test]
fn a_contact_written_with_no_revoked_key_is_replaced_by_one_that_has_some() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let plain = contact(&pin, (1, b"doc"), (6, b"list v6"));
    replace(&profile.database, &alice, None, &plain).unwrap();
    let learned = with_revoked(plain.clone(), &[revoked_key(2)]);

    // Same records, a key added: the compare-and-swap still matches the
    // format 1 bytes, and the store accepts a record that only grew a key.
    replace(&profile.database, &alice, Some(&plain), &learned).unwrap();

    assert!(stored(&profile.database, &alice) == learned);
    assert_eq!(stored_format(&profile, &alice), 3);
}

#[test]
fn a_newer_list_may_add_keys_and_keeps_the_ones_it_had() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let (first_key, second_key) = (revoked_key(2), revoked_key(3));
    let first = with_revoked(contact(&pin, (1, b"doc"), (6, b"list v6")), &[first_key]);
    replace(&profile.database, &alice, None, &first).unwrap();
    let second = with_revoked(
        contact(&pin, (1, b"doc"), (7, b"list v7")),
        &[first_key, second_key],
    );

    replace(&profile.database, &alice, Some(&first), &second).unwrap();

    assert!(stored(&profile.database, &alice) == second);
}

#[test]
fn a_contact_may_grow_its_revoked_keys_while_the_device_list_stays() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let (first_key, second_key) = (revoked_key(2), revoked_key(3));
    let first = with_revoked(contact(&pin, (1, b"doc"), (6, b"list v6")), &[first_key]);
    replace(&profile.database, &alice, None, &first).unwrap();
    let grown = with_revoked(
        contact(&pin, (1, b"doc"), (6, b"list v6")),
        &[first_key, second_key],
    );

    replace(&profile.database, &alice, Some(&first), &grown).unwrap();

    assert!(stored(&profile.database, &alice) == grown);
}

#[test]
fn a_stale_read_cannot_overwrite_a_contact_that_learned_a_key_meanwhile() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let read = contact(&pin, (1, b"doc"), (6, b"list v6"));
    replace(&profile.database, &alice, None, &read).unwrap();
    let learned = with_revoked(read.clone(), &[revoked_key(2)]);
    replace(&profile.database, &alice, Some(&read), &learned).unwrap();

    let outcome = replace(
        &profile.database,
        &alice,
        Some(&read),
        &contact(&pin, (1, b"doc"), (7, b"list v7")),
    );

    assert_eq!(
        outcome,
        Err(StoreError::Contact(ContactError::ContactChanged))
    );
    assert!(stored(&profile.database, &alice) == learned);
}

#[test]
fn a_replacement_that_drops_a_revoked_key_is_refused_whatever_the_list_version() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let (kept, forgotten) = (revoked_key(2), revoked_key(3));
    let learned = with_revoked(
        contact(&pin, (1, b"doc"), (6, b"list v6")),
        &[kept, forgotten],
    );
    replace(&profile.database, &alice, None, &learned).unwrap();

    // The same list, a newer list, and a newer list that holds another key
    // in place of the forgotten one.
    let shrunk = [
        with_revoked(contact(&pin, (1, b"doc"), (6, b"list v6")), &[kept]),
        contact(&pin, (1, b"doc"), (6, b"list v6")),
        with_revoked(contact(&pin, (1, b"doc"), (7, b"list v7")), &[kept]),
        contact(&pin, (1, b"doc"), (7, b"list v7")),
        with_revoked(
            contact(&pin, (1, b"doc"), (7, b"list v7")),
            &[kept, revoked_key(4)],
        ),
    ];
    for newer in &shrunk {
        assert_eq!(
            replace(&profile.database, &alice, Some(&learned), newer),
            Err(StoreError::Contact(ContactError::ContactNotNewer))
        );
    }

    assert!(stored(&profile.database, &alice) == learned);
}

#[test]
fn a_newer_identity_doc_cannot_drop_a_revoked_key() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let learned = with_revoked(
        contact(&pin, (1, b"doc"), (6, b"list v6")),
        &[revoked_key(2)],
    );
    replace(&profile.database, &alice, None, &learned).unwrap();

    let outcome = replace(
        &profile.database,
        &alice,
        Some(&learned),
        &contact(&pin, (2, b"doc v2"), (6, b"list v6")),
    );

    assert_eq!(
        outcome,
        Err(StoreError::Contact(ContactError::ContactNotNewer))
    );
}

#[test]
fn more_revoked_keys_than_the_cap_cannot_be_stored_and_nothing_is_written() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let held = with_revoked(
        contact(&pin, (1, b"doc"), (6, b"list v6")),
        &[revoked_key(2)],
    );
    replace(&profile.database, &alice, None, &held).unwrap();
    let keys: Vec<RevokedKey> = (0..=MAX_REVOKED_KEYS).map(|_| revoked_key(1)).collect();

    let outcome = contact(&pin, (1, b"doc"), (7, b"list v7")).with_revoked_keys(keys);

    assert_eq!(
        outcome.err(),
        Some(StoreError::Contact(ContactError::ContactRevokedKeysFull))
    );
    assert!(stored(&profile.database, &alice) == held);
}

#[test]
fn the_most_revoked_keys_can_be_stored() {
    let mut profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let keys: Vec<RevokedKey> = (0..MAX_REVOKED_KEYS).map(|_| revoked_key(1)).collect();
    let held = with_revoked(contact(&pin, (1, b"doc"), (6, b"list v6")), &keys);
    replace(&profile.database, &alice, None, &held).unwrap();

    profile.restart();

    assert_eq!(
        stored(&profile.database, &alice).revoked_keys().len(),
        MAX_REVOKED_KEYS
    );
}

#[test]
fn a_stored_record_with_a_revoked_count_above_the_cap_is_malformed() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let held = with_revoked(contact(&pin, (1, b"doc"), (2, b"list")), &[revoked_key(2)]);
    replace(&profile.database, &alice, None, &held).unwrap();
    // Format, two versions, the pin, two lengths, then the two-byte count.
    let count_at = 1 + 8 + 8 + PQ_PUBLIC_KEY_LEN + 4 + 4;
    edited(&profile, &alice, |record| {
        record[count_at..count_at + 2]
            .copy_from_slice(&u16::try_from(MAX_REVOKED_KEYS + 1).unwrap().to_be_bytes());
    });

    assert_eq!(
        load(&profile.database, &alice).err(),
        Some(StoreError::Contact(ContactError::ContactMalformed))
    );
}

#[test]
fn a_stored_revoked_key_that_is_not_canonical_is_malformed() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let held = with_revoked(contact(&pin, (1, b"doc"), (2, b"list")), &[revoked_key(2)]);
    replace(&profile.database, &alice, None, &held).unwrap();
    // The record ends with the entry: device id, then the key's type byte.
    edited(&profile, &alice, |record| {
        let type_byte_at = record.len() - 33;
        record[type_byte_at] = 0;
    });

    assert_eq!(
        load(&profile.database, &alice).err(),
        Some(StoreError::Contact(ContactError::ContactMalformed))
    );
}

// Format 2, written by PS-449 (legacy stale lists)

/// What PS-449 wrote for `plain` with `lists`: format 2, a count byte after the
/// two lengths, the lists after the two records.
fn legacy_format_two(plain: &[u8], lists: &[&[u8]]) -> Vec<u8> {
    let count_at = 1 + 8 + 8 + PQ_PUBLIC_KEY_LEN + 4 + 4;
    let mut bytes = plain.to_vec();
    bytes[0] = 2;
    bytes.insert(count_at, u8::try_from(lists.len()).unwrap());
    for list in lists {
        bytes.extend_from_slice(&u32::try_from(list.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(list);
    }
    bytes
}

/// Stores a format 2 record for `alice` as an earlier build wrote it.
fn store_legacy(profile: &Profile, alice: &AccountId, plain: &ContactRecord, lists: &[&[u8]]) {
    replace(&profile.database, alice, None, plain).unwrap();
    let name = record_name(alice);
    let plain_bytes = profile.database.get(&name).unwrap().unwrap().to_vec();
    profile
        .database
        .put(&name, &legacy_format_two(&plain_bytes, lists))
        .unwrap();
}

#[test]
fn a_format_two_record_loads_as_legacy_stale_lists_with_no_revoked_key() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    store_legacy(
        &profile,
        &alice,
        &contact(&pin, (2, b"doc v2"), (6, b"list v6")),
        &[b"stale v4", b"stale v5"],
    );

    let loaded = stored(&profile.database, &alice);

    assert_eq!(
        loaded.legacy_stale_device_lists(),
        [b"stale v4".to_vec(), b"stale v5".to_vec()]
    );
    assert_eq!(loaded.revoked_keys().len(), 0);
    assert_holds(&profile.database, &alice, (2, b"doc v2"), (6, b"list v6"));
}

#[test]
fn a_format_two_record_is_replaced_by_the_same_contact_with_revoked_keys() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let plain = contact(&pin, (1, b"doc"), (6, b"list v6"));
    store_legacy(&profile, &alice, &plain, &[b"stale v4"]);
    let read = stored(&profile.database, &alice);
    let migrated = with_revoked(plain, &[revoked_key(2)]);

    // The compare-and-swap matches the format 2 bytes the profile holds.
    replace(&profile.database, &alice, Some(&read), &migrated).unwrap();

    let loaded = stored(&profile.database, &alice);
    assert!(loaded == migrated);
    assert_eq!(loaded.legacy_stale_device_lists().len(), 0);
    assert_eq!(stored_format(&profile, &alice), 3);
}

#[test]
fn a_format_two_record_read_and_written_back_is_unchanged() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    store_legacy(
        &profile,
        &alice,
        &contact(&pin, (1, b"doc"), (6, b"list v6")),
        &[b"stale v4"],
    );
    let before = profile
        .database
        .get(&record_name(&alice))
        .unwrap()
        .unwrap()
        .to_vec();
    let read = stored(&profile.database, &alice);

    // A replacement equal to what was read matches the stored bytes.
    replace(&profile.database, &alice, Some(&read), &read).unwrap();

    let after = profile
        .database
        .get(&record_name(&alice))
        .unwrap()
        .unwrap()
        .to_vec();
    assert_eq!(after, before);
}

// Format 4, the reload guard (ADR 0011 section 2.6, merge list, point 5)

/// `record` with `allowed` and `pinned` pairs as its reload guard.
fn guarded(record: ContactRecord, allowed: &[RevokedKey], pinned: &[RevokedKey]) -> ContactRecord {
    record
        .with_reload_guard(allowed.to_vec(), pinned.to_vec())
        .unwrap()
}

/// A contact that holds the list of `version` and `pinned` as its one pin: the
/// account, its pin, the profile that stores it and the record stored.
fn contact_with_a_pin(
    version: u64,
    pinned: RevokedKey,
) -> (Profile, AccountId, IdentityPqPublicKey, ContactRecord) {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let held = guarded(
        contact(&pin, (1, b"doc"), (version, b"list")),
        &[],
        &[pinned],
    );
    replace(&profile.database, &alice, None, &held).unwrap();
    (profile, alice, pin, held)
}

/// The same pair under another id.
fn under_id(pair: RevokedKey, id: u8) -> RevokedKey {
    (DeviceId::new(id).unwrap(), pair.1)
}

#[test]
fn a_format_4_record_loads_back_byte_for_byte_after_a_restart() {
    let mut profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let held = guarded(
        with_revoked(
            contact(&pin, (2, b"doc v2"), (6, b"list v6")),
            &[revoked_key(9)],
        ),
        &[revoked_key(1), revoked_key(2)],
        &[revoked_key(3)],
    );
    replace(&profile.database, &alice, None, &held).unwrap();

    profile.restart();

    let loaded = stored(&profile.database, &alice);
    assert!(loaded == held);
    assert_eq!(stored_format(&profile, &alice), 4);
    // The compare-and-swap matches the stored bytes only if decoding and
    // encoding again give them back exactly.
    replace(&profile.database, &alice, Some(&loaded), &loaded).unwrap();
    let guard = loaded.reload_guard().expect("a guard");
    assert_eq!((guard.allowed().len(), guard.pinned().len()), (2, 1));
}

#[test]
fn a_guard_with_two_pins_under_one_id_round_trips_and_loads() {
    let mut profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let held = guarded(
        contact(&pin, (1, b"doc"), (6, b"list v6")),
        &[],
        &[revoked_key(5), revoked_key(5)],
    );
    replace(&profile.database, &alice, None, &held).unwrap();

    profile.restart();

    let loaded = stored(&profile.database, &alice);
    assert!(loaded == held);
    let pinned = loaded.reload_guard().expect("a guard").pinned();
    assert_eq!((pinned.len(), pinned[0].0), (2, pinned[1].0));
}

#[test]
fn a_lifted_pin_moved_to_allowed_at_a_higher_version_is_accepted() {
    let pinned = revoked_key(2);
    // To a record that still holds a guard, and to one that holds none.
    for lifted in [true, false] {
        let (profile, alice, pin, held) = contact_with_a_pin(5, pinned);
        let newer = contact(&pin, (1, b"doc"), (6, b"list v6"));
        let newer = if lifted {
            guarded(newer, &[pinned], &[])
        } else {
            newer
        };

        replace(&profile.database, &alice, Some(&held), &newer).unwrap();

        assert!(stored(&profile.database, &alice) == newer);
    }
}

#[test]
fn the_same_at_an_equal_version_is_refused() {
    let pinned = revoked_key(2);
    let (profile, alice, pin, held) = contact_with_a_pin(5, pinned);
    // Equal version, equal bytes: the pin moved to the allowed pairs, and the
    // guard stripped altogether.
    let same_list = contact(&pin, (1, b"doc"), (5, b"list"));
    for newer in [guarded(same_list.clone(), &[pinned], &[]), same_list] {
        assert_eq!(
            replace(&profile.database, &alice, Some(&held), &newer),
            Err(StoreError::Contact(ContactError::ContactNotNewer))
        );
    }

    assert!(stored(&profile.database, &alice) == held);
}

#[test]
fn a_pin_whose_id_rises_is_refused() {
    let pinned = revoked_key(2);
    let (profile, alice, pin, held) = contact_with_a_pin(5, pinned);
    let higher = under_id(pinned, 3);
    let newer = contact(&pin, (1, b"doc"), (6, b"list v6"));
    // As a pin and as an allowed pair of a newer list.
    for replacement in [
        guarded(newer.clone(), &[], &[higher]),
        guarded(newer, &[higher], &[]),
    ] {
        assert_eq!(
            replace(&profile.database, &alice, Some(&held), &replacement),
            Err(StoreError::Contact(ContactError::ContactNotNewer))
        );
    }

    assert!(stored(&profile.database, &alice) == held);
}

#[test]
fn a_format_4_replacement_that_drops_a_held_pin_or_allowed_key_is_refused() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let (allowed, pinned) = (revoked_key(1), revoked_key(2));
    let held = guarded(
        contact(&pin, (1, b"doc"), (5, b"list")),
        &[allowed],
        &[pinned],
    );
    replace(&profile.database, &alice, None, &held).unwrap();
    let newer = contact(&pin, (1, b"doc"), (6, b"list v6"));

    // Newer lists with a guard that forgets the pin, forgets the allowed pair,
    // or both.
    for replacement in [
        guarded(newer.clone(), &[allowed], &[]),
        guarded(newer.clone(), &[], &[pinned]),
        guarded(newer.clone(), &[], &[]),
    ] {
        assert_eq!(
            replace(&profile.database, &alice, Some(&held), &replacement),
            Err(StoreError::Contact(ContactError::ContactNotNewer))
        );
    }

    // Control: a guard that keeps both is accepted at the newer version.
    let keeps_both = guarded(newer, &[allowed, pinned], &[]);
    replace(&profile.database, &alice, Some(&held), &keeps_both).unwrap();
}

#[test]
fn a_pinned_key_moved_to_the_revoked_set_is_accepted() {
    let pinned = revoked_key(2);
    // At the same version, with a guard and without one.
    for keeps_a_guard in [true, false] {
        let (profile, alice, pin, held) = contact_with_a_pin(5, pinned);
        let revoking = with_revoked(contact(&pin, (1, b"doc"), (5, b"list")), &[pinned]);
        let newer = if keeps_a_guard {
            guarded(revoking, &[], &[])
        } else {
            revoking
        };

        replace(&profile.database, &alice, Some(&held), &newer).unwrap();

        assert!(stored(&profile.database, &alice) == newer);
    }
}

/// The lookup of one held contact by the account bytes a card claims.
mod held_claim;

/// The accounts a profile holds contacts of (PS-920), for the start-up sweep of
/// `PS-348`: real signed `IdentityDoc` bytes, because the id is derived from them.
mod stored_account_ids {
    use pigeon_crypto::account::AccountId;
    use pigeon_crypto::identity_pq::IdentityPqPublicKey;
    use pigeon_crypto::identity_records::RecordSigner;
    use pigeon_crypto::identity_records::identity_doc::account_of_doc;
    use pigeon_crypto::mothers;
    use pigeon_crypto::seed::Seed;
    use pigeon_crypto::work_count;
    use pigeon_proto::identity_records::{IdentityDoc, RecordSignature, Signed};
    use pigeon_store::contacts::{
        ContactRecord, SignedRecord, held_account_of_claim, replace, stored_account_ids,
    };
    use pigeon_store::database::Database;
    use pigeon_store::error::{ContactError, StoreError};

    use super::{ALICE_SEED, BOB_SEED, Profile, account_of, contact, record_name};

    pub(super) fn identity_doc(seed: &[u8]) -> Vec<u8> {
        let seed = Seed::from_provisioning(seed).unwrap();
        let identity = seed.identity().unwrap();
        let identity_pq = seed.identity_pq().unwrap();
        RecordSigner::new(&identity, &identity_pq)
            .unwrap()
            .identity_doc(1, Vec::new())
            .unwrap()
    }

    /// Stores under the account of `name_seed` a contact holding `doc`, pinned
    /// to the ML-DSA-87 key of `name_seed`.
    pub(super) fn store(database: &Database, name_seed: &[u8], doc: Vec<u8>) -> AccountId {
        let (account_id, pin) = account_of(name_seed);
        store_pinned(database, &account_id, pin, doc);
        account_id
    }

    /// Stores under the row of `account_id` a contact pinned to `pin` holding
    /// `doc`.
    pub(super) fn store_pinned(
        database: &Database,
        account_id: &AccountId,
        pin: IdentityPqPublicKey,
        doc: Vec<u8>,
    ) {
        let record = ContactRecord::new(
            pin,
            SignedRecord::new(1, doc).unwrap(),
            SignedRecord::new(1, b"list".to_vec()).unwrap(),
        );
        replace(database, account_id, None, &record).unwrap();
    }

    /// Stores under the row of the account of `name_seed` the document of
    /// `doc_seed`, pinned to the document's own ML-DSA-87 key, so only the row
    /// name tells the record apart from the contact of `doc_seed`.
    pub(super) fn store_under_another_name(
        database: &Database,
        name_seed: &[u8],
        doc_seed: &[u8],
    ) -> AccountId {
        let (account_id, _) = account_of(name_seed);
        let (_, doc_pin) = account_of(doc_seed);
        store_pinned(database, &account_id, doc_pin, identity_doc(doc_seed));
        account_id
    }

    /// Holds, beside the contact of `classical_seed`, the account that shares
    /// its classical key with the ML-DSA-87 key of `pq_seed` (the
    /// self-consistent mode (b) document of the test-only signer), each pinned
    /// to its own ML-DSA-87 key. Returns the two accounts, the seed's first.
    pub(super) fn hold_two_sharing_a_classical_key(
        database: &Database,
        classical_seed: &[u8],
        pq_seed: &[u8],
    ) -> (AccountId, AccountId) {
        let own = store(database, classical_seed, identity_doc(classical_seed));
        let identity = Seed::from_provisioning(classical_seed)
            .unwrap()
            .identity()
            .unwrap();
        let foreign_pq = Seed::from_provisioning(pq_seed)
            .unwrap()
            .identity_pq()
            .unwrap();
        let twin_doc = RecordSigner::shared_classical_key_identity_doc_for_tests(
            &identity,
            &foreign_pq,
            1,
            Vec::new(),
        )
        .unwrap();
        let twin = account_of_doc(&twin_doc).unwrap();
        let (_, foreign_pin) = account_of(pq_seed);
        store_pinned(database, &twin, foreign_pin, twin_doc);
        (own, twin)
    }

    /// The real document of `seed` with `edit` applied, encoded again.
    pub(super) fn edited_doc(seed: &[u8], edit: impl FnOnce(&mut Signed<IdentityDoc>)) -> Vec<u8> {
        let mut signed = Signed::<IdentityDoc>::decode(&identity_doc(seed)).unwrap();
        edit(&mut signed);
        signed.encode().unwrap()
    }

    fn accounts_ok(listed: Vec<Result<AccountId, StoreError>>) -> Vec<AccountId> {
        listed.into_iter().map(Result::unwrap).collect()
    }

    /// Ascending by the row name, the order of the listing.
    fn in_name_order(mut accounts: Vec<AccountId>) -> Vec<AccountId> {
        accounts.sort_by_key(record_name);
        accounts
    }

    #[test]
    fn a_profile_with_no_contact_lists_no_account() {
        let profile = Profile::new();
        assert_eq!(stored_account_ids(&profile.database).unwrap(), Vec::new());
    }

    #[test]
    fn the_account_of_each_stored_contact_is_listed_once() {
        let profile = Profile::new();
        let alice = store(&profile.database, ALICE_SEED, identity_doc(ALICE_SEED));
        let bob = store(&profile.database, BOB_SEED, identity_doc(BOB_SEED));

        let listed = accounts_ok(stored_account_ids(&profile.database).unwrap());

        assert_eq!(listed, in_name_order(vec![alice, bob]));
    }

    #[test]
    fn names_outside_the_contacts_are_not_listed() {
        let profile = Profile::new();
        let alice = store(&profile.database, ALICE_SEED, identity_doc(ALICE_SEED));
        for name in ["contact.v2.00", "contact.v1", "contacts", "own.records.v1"] {
            profile.database.put(name, b"not a contact").unwrap();
        }

        let listed = accounts_ok(stored_account_ids(&profile.database).unwrap());

        assert_eq!(listed, vec![alice]);
    }

    /// The sweep of `PS-348` (case B12): one bad contact does not hide the others.
    fn assert_one_malformed_and_bob_listed(database: &Database) {
        let bob = store(database, BOB_SEED, identity_doc(BOB_SEED));
        let listed = stored_account_ids(database).unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(
            listed
                .iter()
                .filter(|entry| **entry == Err(StoreError::Contact(ContactError::ContactMalformed)))
                .count(),
            1
        );
        assert!(listed.contains(&Ok(bob)));
    }

    #[test]
    fn a_record_the_store_cannot_read_is_malformed_and_the_others_are_listed() {
        let profile = Profile::new();
        let (alice, _) = account_of(ALICE_SEED);
        profile
            .database
            .put(&record_name(&alice), b"not a contact record")
            .unwrap();

        assert_one_malformed_and_bob_listed(&profile.database);
    }

    #[test]
    fn an_identity_doc_that_does_not_decode_is_malformed_and_the_others_are_listed() {
        let profile = Profile::new();
        let (alice, pin) = account_of(ALICE_SEED);
        replace(
            &profile.database,
            &alice,
            None,
            &contact(&pin, (1, b"doc"), (1, b"list")),
        )
        .unwrap();

        assert_one_malformed_and_bob_listed(&profile.database);
    }

    #[test]
    fn an_identity_key_that_is_not_canonical_is_malformed_and_the_others_are_listed() {
        let profile = Profile::new();
        let doc = edited_doc(ALICE_SEED, |signed| {
            signed.fields.identity_public_key[0] = 0x06;
        });
        store(&profile.database, ALICE_SEED, doc);

        assert_one_malformed_and_bob_listed(&profile.database);
    }

    /// One value, one encoding: a document cannot speak for the row of another
    /// account, so no sweep of that account starts from it. The pin is the
    /// document's own key, so only the row name refuses it.
    #[test]
    fn a_document_stored_under_the_name_of_another_account_is_malformed() {
        let profile = Profile::new();
        store_under_another_name(&profile.database, ALICE_SEED, BOB_SEED);

        assert_eq!(
            stored_account_ids(&profile.database).unwrap(),
            vec![Err(StoreError::Contact(ContactError::ContactMalformed))]
        );
    }

    /// F6 mode (b): one classical key with two ML-DSA-87 keys is two accounts,
    /// each the account of its own row's document and pin.
    #[test]
    fn two_contacts_sharing_a_classical_key_are_two_rows() {
        let profile = Profile::new();
        let (alice, twin) = hold_two_sharing_a_classical_key(
            &profile.database,
            mothers::provisioning_a(),
            mothers::provisioning_b(),
        );
        let classical_key_of = |account_id: &AccountId| {
            let held = super::stored(&profile.database, account_id);
            Signed::<IdentityDoc>::decode(held.identity_doc().bytes())
                .unwrap()
                .fields
                .identity_public_key
        };

        let listed = accounts_ok(stored_account_ids(&profile.database).unwrap());

        assert_ne!(alice, twin);
        assert_eq!(classical_key_of(&alice), classical_key_of(&twin));
        assert_eq!(listed, in_name_order(vec![alice, twin]));
    }

    /// A row named by the account of its own document but pinned to another
    /// ML-DSA-87 key does not give that account: the account comes from the
    /// keys the contact is pinned to, never from the document alone.
    #[test]
    fn a_contact_row_whose_doc_pq_key_is_not_its_pin_is_malformed() {
        let profile = Profile::new();
        let seed = mothers::provisioning_a();
        let doc = identity_doc(seed);
        let alice = account_of_doc(&doc).unwrap();
        let (_, other_pin) = account_of(mothers::provisioning_b());
        store_pinned(&profile.database, &alice, other_pin, doc);

        assert_eq!(
            stored_account_ids(&profile.database).unwrap(),
            vec![Err(StoreError::Contact(ContactError::ContactMalformed))]
        );
        assert_eq!(
            held_account_of_claim(&profile.database, alice.as_bytes()),
            Err(StoreError::Contact(ContactError::ContactMalformed))
        );
    }

    /// The listing runs at every open of a profile, so it costs no signature
    /// (`PS-348`, case B11): a corrupted signature is not even looked at.
    #[test]
    fn the_listing_checks_no_signature() {
        let profile = Profile::new();
        let doc = edited_doc(ALICE_SEED, |signed| {
            let (mut classical, mut post_quantum) = (
                *signed.signature.classical(),
                Box::new(*signed.signature.post_quantum()),
            );
            classical[0] ^= 1;
            post_quantum[0] ^= 1;
            signed.signature = RecordSignature::new(classical, post_quantum);
        });
        let alice = store(&profile.database, ALICE_SEED, doc);
        work_count::reset();

        let listed = accounts_ok(stored_account_ids(&profile.database).unwrap());

        let work = work_count::take();
        assert_eq!(listed, vec![alice]);
        assert_eq!(work.classical_signature_checks, 0);
        assert_eq!(work.post_quantum_signature_checks, 0);
    }

    #[allow(
        clippy::type_complexity,
        reason = "the binding spells the full signature on purpose; an alias would hide it"
    )]
    #[test]
    fn the_listing_takes_only_the_database() {
        let _: fn(&Database) -> Result<Vec<Result<AccountId, StoreError>>, StoreError> =
            stored_account_ids;
    }
}
