// SPDX-License-Identifier: AGPL-3.0-only
//! Two handles racing `put_if_absent` and `load_or_create`: exactly one winner.

use super::support::{new_database, real_keys, reopen, stored_record};
use pigeon_store::database::Database;
use pigeon_store::device_state::DeviceState;
use std::sync::Barrier;

/// Two handles on one file: the second `put_if_absent` of the same name does
/// not insert and does not change the stored value (PS-389).
#[test]
fn put_if_absent_inserts_once_across_two_handles_and_keeps_the_first_value() {
    let (root_key, database_key, wrapped) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (path, first) = new_database(&directory, &database_key);
    let second = reopen(&path, &root_key, &wrapped);

    assert!(first.put_if_absent("name", b"first").unwrap());
    assert!(!second.put_if_absent("name", b"second").unwrap());
    assert_eq!(first.get("name").unwrap().unwrap().as_slice(), b"first");
    assert_eq!(second.get("name").unwrap().unwrap().as_slice(), b"first");
    // `put` stays an upsert; only `put_if_absent` refuses to replace.
    first.put("name", b"replaced").unwrap();
    assert!(!second.put_if_absent("name", b"third").unwrap());
    assert_eq!(second.get("name").unwrap().unwrap().as_slice(), b"replaced");
}

/// Two threads race `put_if_absent` with different values: exactly one wins
/// and both handles read the winner's value.
#[test]
fn racing_put_if_absent_calls_have_exactly_one_winner() {
    let (root_key, database_key, wrapped) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (path, first) = new_database(&directory, &database_key);
    let second = reopen(&path, &root_key, &wrapped);
    let barrier = Barrier::new(2);

    // `Database` is `Send` but not `Sync`: each thread owns its handle and
    // hands it back.
    let race = |database: Database, value: &'static [u8]| {
        let barrier = &barrier;
        move || {
            barrier.wait();
            let won = database.put_if_absent("race", value).unwrap();
            (won, database)
        }
    };
    let ((first_won, first), (second_won, second)) = std::thread::scope(|scope| {
        let first_thread = scope.spawn(race(first, b"from first"));
        let second_thread = scope.spawn(race(second, b"from second"));
        (first_thread.join().unwrap(), second_thread.join().unwrap())
    });

    assert_ne!(first_won, second_won, "exactly one insert");
    let winner: &[u8] = if first_won {
        b"from first"
    } else {
        b"from second"
    };
    assert_eq!(first.get("race").unwrap().unwrap().as_slice(), winner);
    assert_eq!(second.get("race").unwrap().unwrap().as_slice(), winner);
}

/// Two handles on one profile file both create the device state at the same
/// moment (PS-389): both end with the one stored identity.
#[test]
fn two_handles_racing_load_or_create_end_with_one_device_identity() {
    let (root_key, database_key, wrapped) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (path, first) = new_database(&directory, &database_key);
    let second = reopen(&path, &root_key, &wrapped);
    let barrier = Barrier::new(2);

    let root_key = &root_key;
    let race = |database: Database| {
        let barrier = &barrier;
        move || {
            barrier.wait();
            let state = DeviceState::load_or_create(&database, root_key).unwrap();
            let identity = (
                state.registration_id(),
                state.auth_key().public_key().unwrap(),
            );
            (identity, database)
        }
    };
    let ((first_identity, first), (second_identity, second)) = std::thread::scope(|scope| {
        let first_thread = scope.spawn(race(first));
        let second_thread = scope.spawn(race(second));
        (first_thread.join().unwrap(), second_thread.join().unwrap())
    });

    assert_eq!(first_identity.0, second_identity.0, "registration id");
    assert_eq!(first_identity.1, second_identity.1, "public auth key");
    // The stored record is that identity, seen by either handle.
    assert_eq!(stored_record(&first), stored_record(&second));
    let stored = DeviceState::load(&second, root_key).unwrap().unwrap();
    assert_eq!(stored.registration_id(), first_identity.0);
    assert_eq!(stored.auth_key().public_key().unwrap(), first_identity.1);
}

/// The deterministic form of the race: a state already inserted through the
/// other handle is returned as stored, never replaced by a newly drawn one.
#[test]
fn load_or_create_returns_the_state_another_handle_inserted_first() {
    let (root_key, database_key, wrapped) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (path, first) = new_database(&directory, &database_key);
    let second = reopen(&path, &root_key, &wrapped);

    let created = DeviceState::load_or_create(&first, &root_key).unwrap();
    let record = stored_record(&first);
    let again = DeviceState::load_or_create(&second, &root_key).unwrap();
    assert_eq!(again.registration_id(), created.registration_id());
    assert_eq!(
        again.auth_key().public_key().unwrap(),
        created.auth_key().public_key().unwrap()
    );
    assert_eq!(stored_record(&second), record, "record not rewritten");
}

// --- A device state stored with a key made before the profile (PS-719) ---
