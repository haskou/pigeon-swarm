// SPDX-License-Identifier: AGPL-3.0-only
//! Replacing the record by compare-and-swap: one winner, stale and absent records, the cap and another device.

use super::support::{
    RECORD_NAME, device, new_database, prekeys, real_keys, registration, reopen, sorted,
};
use pigeon_crypto::error::CryptoError;
use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::prekey_batch::generate_one_time_prekeys;
use pigeon_crypto::prekeys::{MAX_HELD_ONE_TIME_PREKEYS, PrivatePrekeys};
use pigeon_store::database::Database;
use pigeon_store::error::{PrekeyError, StoreError};
use pigeon_store::private_prekeys;
use pigeon_store::private_prekeys::HeldPrekeys;

/// A set sealed and kept, the first two of its one-time prekey ids, and the
/// sealed bytes as stored.
fn kept_set(database: &Database, root_key: &RootKey, one_time: usize) -> (Vec<u32>, Vec<u8>) {
    let kept = prekeys(1, 7, one_time);
    private_prekeys::keep(database, root_key, &kept).unwrap();
    let stored = database.get(RECORD_NAME).unwrap().unwrap().to_vec();
    (kept.one_time_prekey_ids(), stored)
}

/// Loads the set with its seal and removes the one-time prekey `id`.
fn without(
    database: &Database,
    root_key: &RootKey,
    id: u32,
) -> (PrivatePrekeys, zeroize::Zeroizing<Vec<u8>>) {
    let HeldPrekeys {
        prekeys: mut set,
        sealed,
    } = private_prekeys::load_with_seal(database, root_key, registration(7), device(1))
        .unwrap()
        .unwrap();
    assert!(set.remove_one_time_prekey(id));
    (set, sealed)
}

fn replace(
    database: &Database,
    root_key: &RootKey,
    expected: &[u8],
    set: &PrivatePrekeys,
) -> Result<(), StoreError> {
    private_prekeys::replace(
        database,
        root_key,
        registration(7),
        device(1),
        expected,
        set,
    )
}

fn held_ids(database: &Database, root_key: &RootKey) -> Vec<u32> {
    sorted(
        private_prekeys::load(database, root_key, registration(7), device(1))
            .unwrap()
            .unwrap()
            .one_time_prekey_ids(),
    )
}

#[test]
fn load_with_seal_returns_the_stored_bytes_next_to_the_set() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (ids, stored) = kept_set(&database, &root_key, 3);

    let HeldPrekeys {
        prekeys: set,
        sealed,
    } = private_prekeys::load_with_seal(&database, &root_key, registration(7), device(1))
        .unwrap()
        .unwrap();

    assert_eq!(*sealed, stored);
    assert_eq!(sorted(set.one_time_prekey_ids()), sorted(ids));
}

#[test]
fn a_set_with_a_spent_prekey_removed_replaces_the_record_and_survives_a_restart() {
    let (root_key, database_key, wrapped) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (path, database) = new_database(&directory, &database_key);
    let (ids, stored) = kept_set(&database, &root_key, 4);
    let (set, sealed) = without(&database, &root_key, ids[1]);

    replace(&database, &root_key, &sealed, &set).unwrap();
    drop(database);

    let database = reopen(&path, &root_key, &wrapped);
    let mut expected = ids;
    expected.remove(1);
    assert_eq!(held_ids(&database, &root_key), sorted(expected));
    assert_ne!(database.get(RECORD_NAME).unwrap().unwrap().to_vec(), stored);
}

#[test]
fn of_two_handles_that_read_the_same_record_exactly_one_replace_wins() {
    let (root_key, database_key, wrapped) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (path, first) = new_database(&directory, &database_key);
    let second = reopen(&path, &root_key, &wrapped);
    let (ids, _) = kept_set(&first, &root_key, 5);
    let (first_set, first_sealed) = without(&first, &root_key, ids[0]);
    let (second_set, second_sealed) = without(&second, &root_key, ids[1]);

    let winner = replace(&first, &root_key, &first_sealed, &first_set);
    let loser = replace(&second, &root_key, &second_sealed, &second_set);

    assert_eq!(winner, Ok(()));
    assert_eq!(
        loser,
        Err(StoreError::Prekey(PrekeyError::PrivatePrekeysChanged))
    );
    // The record is the winner's: the key the loser tried to drop is still held.
    let mut expected = ids;
    expected.remove(0);
    assert_eq!(held_ids(&second, &root_key), sorted(expected));
}

#[test]
fn two_threads_racing_to_replace_the_same_record_have_exactly_one_winner() {
    let (root_key, database_key, wrapped) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (path, first) = new_database(&directory, &database_key);
    let second = reopen(&path, &root_key, &wrapped);
    let (ids, _) = kept_set(&first, &root_key, 5);
    let attempts = [(first, ids[0]), (second, ids[1])].map(|(database, id)| {
        let (set, sealed) = without(&database, &root_key, id);
        (database, set, sealed)
    });
    let barrier = std::sync::Barrier::new(2);

    // A `Database` is `Send` but not `Sync`: each thread owns its handle and
    // gives it back.
    let results: Vec<(Database, Result<(), StoreError>)> = std::thread::scope(|scope| {
        let threads: Vec<_> = attempts
            .into_iter()
            .map(|(database, set, sealed)| {
                let (barrier, root_key) = (&barrier, &root_key);
                scope.spawn(move || {
                    barrier.wait();
                    let outcome = replace(&database, root_key, &sealed, &set);
                    (database, outcome)
                })
            })
            .collect();
        threads.into_iter().map(|t| t.join().unwrap()).collect()
    });

    let outcomes: Vec<_> = results.iter().map(|(_, outcome)| *outcome).collect();
    assert_eq!(
        outcomes.iter().filter(|o| o.is_ok()).count(),
        1,
        "{outcomes:?}"
    );
    assert!(outcomes.contains(&Err(StoreError::Prekey(PrekeyError::PrivatePrekeysChanged))));
    assert_eq!(held_ids(&results[0].0, &root_key).len(), 4);
}

#[test]
fn a_stale_expected_record_loses_and_leaves_the_stored_one_untouched() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (ids, stored) = kept_set(&database, &root_key, 3);
    let (set, mut sealed) = without(&database, &root_key, ids[0]);
    sealed[0] ^= 0xFF;

    let outcome = replace(&database, &root_key, &sealed, &set);

    assert_eq!(
        outcome,
        Err(StoreError::Prekey(PrekeyError::PrivatePrekeysChanged))
    );
    assert_eq!(database.get(RECORD_NAME).unwrap().unwrap().to_vec(), stored);
}

#[test]
fn replacing_a_record_that_is_not_there_writes_nothing() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let set = prekeys(1, 7, 2);

    let outcome = replace(&database, &root_key, b"anything", &set);

    assert_eq!(
        outcome,
        Err(StoreError::Prekey(PrekeyError::PrivatePrekeysChanged))
    );
    assert!(database.get(RECORD_NAME).unwrap().is_none());
}

#[test]
fn a_set_made_for_another_device_cannot_replace_the_record() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (_, stored) = kept_set(&database, &root_key, 3);

    let outcome = replace(&database, &root_key, &stored, &prekeys(1, 8, 3));

    assert_eq!(
        outcome,
        Err(StoreError::Prekey(
            PrekeyError::PrivatePrekeysNotForThisDevice
        ))
    );
    assert_eq!(database.get(RECORD_NAME).unwrap().unwrap().to_vec(), stored);
}

/// A loaded set at the cap refuses one more key, so no replacement above the
/// cap can be built: the set keeps the ids it held and the record its bytes.
#[test]
fn a_merge_into_a_loaded_set_at_the_cap_is_refused_and_the_record_is_untouched() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (_, stored) = kept_set(&database, &root_key, MAX_HELD_ONE_TIME_PREKEYS);
    let HeldPrekeys {
        prekeys: mut set, ..
    } = private_prekeys::load_with_seal(&database, &root_key, registration(7), device(1))
        .unwrap()
        .unwrap();
    let held = set.one_time_prekey_ids();
    let (_, more) = generate_one_time_prekeys(1, &|id| held.contains(&id)).unwrap();

    let refused = set.add_one_time_prekeys(more);

    assert_eq!(refused, Err(CryptoError::TooManyOneTimePrekeys));
    assert_eq!(set.one_time_prekey_ids(), held);
    assert_eq!(database.get(RECORD_NAME).unwrap().unwrap().to_vec(), stored);
}

#[test]
fn room_is_still_checked_against_the_held_count_of_a_loaded_set() {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    kept_set(&database, &root_key, MAX_HELD_ONE_TIME_PREKEYS);
    let held = held_ids(&database, &root_key).len();

    assert_eq!(held, MAX_HELD_ONE_TIME_PREKEYS);
    assert_eq!(
        private_prekeys::ensure_room(held, 1),
        Err(StoreError::Prekey(PrekeyError::HeldPrekeysOverCap))
    );
    assert_eq!(private_prekeys::ensure_room(held - 10, 10), Ok(()));
}
