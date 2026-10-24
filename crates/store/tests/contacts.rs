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

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use pigeon_crypto::account::AccountId;
use pigeon_crypto::identity_pq::IdentityPqPublicKey;
use pigeon_crypto::kdf::UnlockBudget;
use pigeon_crypto::local_protection::database_key::{
    DatabaseKey, WrappedDatabaseKey, create_database_key, open_database_key,
};
use pigeon_crypto::local_protection::{
    MonotonicClock, PasswordRule, RootKey, UnlockEnvironment, UpgradeGate, create_password_only,
};
use pigeon_crypto::password::Password;
use pigeon_crypto::seed::Seed;
use pigeon_platform::memory::{MemInfo, MemoryProbe};
use pigeon_store::contacts::{
    self, ContactRecord, MAX_SIGNED_RECORD_BYTES, MAX_STALE_DEVICE_LISTS, SignedRecord, load,
    replace,
};
use pigeon_store::database::Database;
use pigeon_store::error::StoreError;

const ALICE_SEED: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const BOB_SEED: &[u8] = b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98";

struct UnknownMemory;

impl MemoryProbe for UnknownMemory {
    fn read(&self) -> Option<MemInfo> {
        None
    }
}

struct CountingClock(AtomicU64);

impl MonotonicClock for CountingClock {
    fn now(&self) -> Duration {
        Duration::from_millis(self.0.fetch_add(1, Ordering::SeqCst))
    }
}

/// Serializes the 256 MiB Argon2 matrices across test processes (the same
/// lock file as `pigeon-crypto`'s tests, handbook "Toolchain").
fn exclusive_memory_lock() -> File {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(std::env::temp_dir().join("pigeon-crypto-argon2-heavy.lock"))
        .unwrap();
    file.lock().unwrap();
    file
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
        let _lock = exclusive_memory_lock();
        let password = Password::for_set("contacts test password").unwrap();
        let (memory, clock, gate) = (
            UnknownMemory,
            CountingClock(AtomicU64::new(0)),
            UpgradeGate::new(),
        );
        let environment = UnlockEnvironment {
            password_rule: PasswordRule::Optional,
            memory: &memory,
            clock: &clock,
            budget: UnlockBudget::DEFAULT,
            upgrade_gate: &gate,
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

fn account_of(seed: &[u8]) -> (AccountId, IdentityPqPublicKey) {
    let seed = Seed::from_provisioning(seed).unwrap();
    let account_id = AccountId::of(&seed.identity().unwrap().public_key().unwrap());
    (
        account_id,
        seed.identity_pq().unwrap().public_key().unwrap(),
    )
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
            Err(StoreError::ContactNotNewer)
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
            Err(StoreError::ContactNotNewer)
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
        Err(StoreError::ContactPinChanged)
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

    assert_eq!(outcome, Err(StoreError::ContactChanged));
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

    assert_eq!(late, Err(StoreError::ContactChanged));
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

    assert_eq!(outcome, Err(StoreError::ContactChanged));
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

    assert_eq!(outcome, Err(StoreError::ContactChanged));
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
    let edits: [(&str, Edit); 6] = [
        ("unknown format", |record| record[0] = 3),
        ("format 2 on a format 1 body", |record| record[0] = 2),
        ("truncated", |record| {
            record.pop();
        }),
        ("trailing byte", |record| record.push(0)),
        ("empty", Vec::clear),
        ("record length over the cap", |record| {
            let length_at = 1 + 8 + 8 + 1952;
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
            Some(StoreError::ContactMalformed),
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

    assert_eq!(outcome, Err(StoreError::ContactChanged));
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
        Some(StoreError::ContactMalformed)
    );
}

// Stale device lists (PS-449)

fn with_stale(record: ContactRecord, lists: &[&[u8]]) -> ContactRecord {
    record
        .with_stale_device_lists(lists.iter().map(|list| list.to_vec()).collect())
        .unwrap()
}

#[test]
fn stale_device_lists_load_back_in_order_after_a_restart() {
    let mut profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let held = with_stale(
        contact(&pin, (2, b"doc v2"), (6, b"list v6")),
        &[b"stale v4", b"stale v5"],
    );
    replace(&profile.database, &alice, None, &held).unwrap();

    profile.restart();

    let loaded = stored(&profile.database, &alice);
    assert!(loaded == held);
    assert_eq!(
        loaded.stale_device_lists(),
        [b"stale v4".to_vec(), b"stale v5".to_vec()]
    );
}

#[test]
fn a_contact_written_before_stale_lists_existed_is_replaced_by_one_that_has_them() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let plain = contact(&pin, (1, b"doc"), (6, b"list v6"));
    replace(&profile.database, &alice, None, &plain).unwrap();
    assert_eq!(
        profile.database.get(&record_name(&alice)).unwrap().unwrap()[0],
        1
    );
    let learned = with_stale(plain.clone(), &[b"stale v4"]);

    // Same records, a stale list added: the compare-and-swap still matches the
    // format 1 bytes, and the store accepts a record that only grew a list.
    replace(&profile.database, &alice, Some(&plain), &learned).unwrap();

    assert!(stored(&profile.database, &alice) == learned);
    assert_eq!(
        profile.database.get(&record_name(&alice)).unwrap().unwrap()[0],
        2
    );
}

#[test]
fn a_newer_list_replaces_the_stale_lists_with_the_ones_the_caller_keeps() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let first = with_stale(contact(&pin, (1, b"doc"), (6, b"list v6")), &[b"stale v4"]);
    replace(&profile.database, &alice, None, &first).unwrap();
    let second = with_stale(
        contact(&pin, (1, b"doc"), (7, b"list v7")),
        &[b"list v6", b"stale v4"],
    );

    replace(&profile.database, &alice, Some(&first), &second).unwrap();

    assert!(stored(&profile.database, &alice) == second);
}

#[test]
fn a_stale_read_cannot_overwrite_a_contact_that_learned_a_stale_list_meanwhile() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let read = contact(&pin, (1, b"doc"), (6, b"list v6"));
    replace(&profile.database, &alice, None, &read).unwrap();
    let learned = with_stale(read.clone(), &[b"stale v4"]);
    replace(&profile.database, &alice, Some(&read), &learned).unwrap();

    let outcome = replace(
        &profile.database,
        &alice,
        Some(&read),
        &contact(&pin, (1, b"doc"), (7, b"list v7")),
    );

    assert_eq!(outcome, Err(StoreError::ContactChanged));
    assert!(stored(&profile.database, &alice) == learned);
}

#[test]
fn more_stale_lists_than_the_cap_cannot_be_stored() {
    let (_, pin) = account_of(ALICE_SEED);
    let lists = vec![b"stale".to_vec(); MAX_STALE_DEVICE_LISTS + 1];

    let outcome = contact(&pin, (1, b"doc"), (1, b"list")).with_stale_device_lists(lists);

    assert_eq!(outcome.err(), Some(StoreError::ContactStaleListsFull));
}

#[test]
fn a_stored_record_with_a_stale_list_count_above_the_cap_is_malformed() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let held = with_stale(contact(&pin, (1, b"doc"), (2, b"list")), &[b"stale"]);
    replace(&profile.database, &alice, None, &held).unwrap();
    // Format, two versions, the pin, two lengths, then the count.
    let count_at = 1 + 8 + 8 + 1952 + 4 + 4;
    edited(&profile, &alice, |record| {
        record[count_at] = u8::try_from(MAX_STALE_DEVICE_LISTS + 1).unwrap();
    });

    assert_eq!(
        load(&profile.database, &alice).err(),
        Some(StoreError::ContactMalformed)
    );
}

// A stale-list set never shrinks without a newer list (PS-460)

#[test]
fn a_contact_that_forgets_a_stale_list_of_the_same_device_list_is_refused() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let learned = with_stale(
        contact(&pin, (1, b"doc"), (6, b"list v6")),
        &[b"stale v4", b"stale v5"],
    );
    replace(&profile.database, &alice, None, &learned).unwrap();

    for kept in [&[b"stale v4".as_slice()][..], &[]] {
        let shrunk = with_stale(contact(&pin, (1, b"doc"), (6, b"list v6")), kept);
        assert_eq!(
            replace(&profile.database, &alice, Some(&learned), &shrunk),
            Err(StoreError::ContactNotNewer)
        );
    }

    assert!(stored(&profile.database, &alice) == learned);
}

#[test]
fn a_newer_identity_doc_cannot_drop_a_stale_list_of_the_same_device_list() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let learned = with_stale(contact(&pin, (1, b"doc"), (6, b"list v6")), &[b"stale v4"]);
    replace(&profile.database, &alice, None, &learned).unwrap();

    let outcome = replace(
        &profile.database,
        &alice,
        Some(&learned),
        &contact(&pin, (2, b"doc v2"), (6, b"list v6")),
    );

    assert_eq!(outcome, Err(StoreError::ContactNotNewer));
}

#[test]
fn a_contact_may_grow_its_stale_lists_while_the_device_list_stays() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let first = with_stale(contact(&pin, (1, b"doc"), (6, b"list v6")), &[b"stale v4"]);
    replace(&profile.database, &alice, None, &first).unwrap();
    let grown = with_stale(
        contact(&pin, (1, b"doc"), (6, b"list v6")),
        &[b"stale v4", b"fork v6"],
    );

    replace(&profile.database, &alice, Some(&first), &grown).unwrap();

    assert!(stored(&profile.database, &alice) == grown);
}
