// SPDX-License-Identifier: AGPL-3.0-only
//! The highest prekey batch sequence sent to each node in the `SQLCipher`
//! database (PS-450): it is kept per node peer id, only goes up, survives a
//! restart, and a malformed record or peer id is refused.
//!
//! The database and its keys are real (Argon2id at 256 MiB, a `SQLCipher`
//! file). The store keeps plain numbers here, so no other crypto is involved.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::time::Duration;

use pigeon_crypto::kdf::UnlockBudget;
use pigeon_crypto::local_protection::database_key::{
    WrappedDatabaseKey, create_database_key, open_database_key,
};
use pigeon_crypto::local_protection::{
    PasswordRule, RootKey, UnlockEnvironment, UpgradeGate, create_password_only,
};
use pigeon_crypto::password::Password;
use pigeon_platform::memory::{MemInfo, MemoryProbe};
use pigeon_platform::monotonic::ManualMonotonicClock;
use pigeon_store::batch_sequence::{MAX_NODE_PEER_ID_BYTES, highest_sent, raise_if, record_sent};
use pigeon_store::database::Database;
use pigeon_store::error::{BatchSequenceError, StoreError};

const NODE_A: &[u8] = b"a node peer id";
const NODE_B: &[u8] = b"another node peer id";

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
        let password = Password::for_set("batch sequence test password").unwrap();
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
        let (database_key, wrapped) = create_database_key(&root_key).unwrap();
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

    fn open_handle(&self) -> Database {
        let key = open_database_key(&self.root_key, &self.wrapped).unwrap();
        Database::open(&self.path, &key).unwrap()
    }

    /// Closes and reopens the database the way a restart does.
    fn restart(&mut self) {
        self.database = self.open_handle();
    }
}

fn record_name_of(node_peer_id: &[u8]) -> String {
    let mut name = String::from("batch.sequence.v1.");
    for byte in node_peer_id {
        name.push(char::from(b"0123456789abcdef"[usize::from(byte >> 4)]));
        name.push(char::from(b"0123456789abcdef"[usize::from(byte & 0x0F)]));
    }
    name
}

#[test]
fn a_node_without_a_recorded_sequence_has_none() {
    let profile = Profile::new();

    assert_eq!(highest_sent(&profile.database, NODE_A), Ok(None));
}

#[test]
fn a_recorded_sequence_is_read_back_and_survives_a_restart() {
    let mut profile = Profile::new();
    record_sent(&profile.database, NODE_A, 7).unwrap();

    assert_eq!(highest_sent(&profile.database, NODE_A), Ok(Some(7)));
    profile.restart();

    assert_eq!(highest_sent(&profile.database, NODE_A), Ok(Some(7)));
}

#[test]
fn the_sequence_goes_up_and_the_highest_one_is_kept() {
    let mut profile = Profile::new();
    for sequence in [1, 2, 10, u64::MAX] {
        record_sent(&profile.database, NODE_A, sequence).unwrap();
        assert_eq!(highest_sent(&profile.database, NODE_A), Ok(Some(sequence)));
    }
    profile.restart();

    assert_eq!(highest_sent(&profile.database, NODE_A), Ok(Some(u64::MAX)));
}

#[test]
fn an_equal_sequence_is_refused_and_the_stored_one_stays() {
    let profile = Profile::new();
    record_sent(&profile.database, NODE_A, 5).unwrap();

    let outcome = record_sent(&profile.database, NODE_A, 5);

    assert_eq!(
        outcome,
        Err(StoreError::BatchSequence(
            BatchSequenceError::BatchSequenceNotHigher
        ))
    );
    assert_eq!(highest_sent(&profile.database, NODE_A), Ok(Some(5)));
}

#[test]
fn a_lower_sequence_is_refused_and_the_stored_one_stays() {
    let mut profile = Profile::new();
    record_sent(&profile.database, NODE_A, 5).unwrap();

    let outcome = record_sent(&profile.database, NODE_A, 4);
    profile.restart();

    assert_eq!(
        outcome,
        Err(StoreError::BatchSequence(
            BatchSequenceError::BatchSequenceNotHigher
        ))
    );
    assert_eq!(highest_sent(&profile.database, NODE_A), Ok(Some(5)));
}

#[test]
fn each_node_peer_id_has_its_own_sequence() {
    let profile = Profile::new();
    record_sent(&profile.database, NODE_A, 9).unwrap();

    assert_eq!(highest_sent(&profile.database, NODE_B), Ok(None));
    record_sent(&profile.database, NODE_B, 2).unwrap();

    assert_eq!(highest_sent(&profile.database, NODE_A), Ok(Some(9)));
    assert_eq!(highest_sent(&profile.database, NODE_B), Ok(Some(2)));
}

#[test]
fn a_zero_is_accepted_for_a_node_with_no_sequence_and_then_only_higher_ones() {
    let profile = Profile::new();

    record_sent(&profile.database, NODE_A, 0).unwrap();

    assert_eq!(highest_sent(&profile.database, NODE_A), Ok(Some(0)));
    assert_eq!(
        record_sent(&profile.database, NODE_A, 0),
        Err(StoreError::BatchSequence(
            BatchSequenceError::BatchSequenceNotHigher
        ))
    );
    record_sent(&profile.database, NODE_A, 1).unwrap();
}

#[test]
fn of_two_handles_that_take_the_same_sequence_only_one_may_send_it() {
    let profile = Profile::new();
    let other = profile.open_handle();
    record_sent(&profile.database, NODE_A, 3).unwrap();

    let late = record_sent(&other, NODE_A, 3);

    assert_eq!(
        late,
        Err(StoreError::BatchSequence(
            BatchSequenceError::BatchSequenceNotHigher
        ))
    );
}

#[test]
fn a_first_write_does_not_overwrite_a_sequence_that_appeared_meanwhile() {
    let profile = Profile::new();
    let other = profile.open_handle();
    record_sent(&other, NODE_A, 8).unwrap();

    // The record is there, so the second handle compares instead of inserting.
    assert_eq!(
        record_sent(&profile.database, NODE_A, 2),
        Err(StoreError::BatchSequence(
            BatchSequenceError::BatchSequenceNotHigher
        ))
    );
    assert_eq!(highest_sent(&profile.database, NODE_A), Ok(Some(8)));
}

#[test]
fn two_threads_taking_the_same_sequence_have_exactly_one_winner() {
    let profile = Profile::new();
    let handles = [profile.open_handle(), profile.open_handle()];
    let barrier = std::sync::Barrier::new(2);

    let outcomes: Vec<Result<(), StoreError>> = std::thread::scope(|scope| {
        let threads: Vec<_> = handles
            .into_iter()
            .map(|database| {
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    record_sent(&database, NODE_A, 4)
                })
            })
            .collect();
        threads.into_iter().map(|t| t.join().unwrap()).collect()
    });

    assert_eq!(
        outcomes.iter().filter(|o| o.is_ok()).count(),
        1,
        "{outcomes:?}"
    );
    assert_eq!(highest_sent(&profile.database, NODE_A), Ok(Some(4)));
}

#[test]
fn a_peer_id_of_no_bytes_or_above_the_cap_is_refused_everywhere() {
    let profile = Profile::new();
    let too_long = vec![1; MAX_NODE_PEER_ID_BYTES + 1];

    for peer_id in [&[][..], &too_long[..]] {
        assert_eq!(
            highest_sent(&profile.database, peer_id),
            Err(StoreError::BatchSequence(
                BatchSequenceError::NodePeerIdInvalid
            ))
        );
        assert_eq!(
            record_sent(&profile.database, peer_id, 1),
            Err(StoreError::BatchSequence(
                BatchSequenceError::NodePeerIdInvalid
            ))
        );
    }
    let at_cap = vec![1; MAX_NODE_PEER_ID_BYTES];
    record_sent(&profile.database, &at_cap, 1).unwrap();
    assert_eq!(highest_sent(&profile.database, &at_cap), Ok(Some(1)));
}

#[test]
fn the_stored_record_is_a_format_byte_and_a_big_endian_sequence() {
    let profile = Profile::new();
    record_sent(&profile.database, NODE_A, 0x0102_0304_0506_0708).unwrap();

    let record = profile
        .database
        .get(&record_name_of(NODE_A))
        .unwrap()
        .unwrap();

    assert_eq!(&record[..], &[1, 1, 2, 3, 4, 5, 6, 7, 8]);
}

#[test]
fn a_record_that_is_not_exactly_what_the_store_writes_is_refused_and_not_rewritten() {
    let profile = Profile::new();
    let name = record_name_of(NODE_A);
    let malformed: [&[u8]; 4] = [
        &[2, 0, 0, 0, 0, 0, 0, 0, 1],
        &[1, 0, 0, 0, 0, 0, 0, 1],
        &[1, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        &[],
    ];

    for record in malformed {
        profile.database.put(&name, record).unwrap();

        assert_eq!(
            highest_sent(&profile.database, NODE_A),
            Err(StoreError::BatchSequence(
                BatchSequenceError::BatchSequenceMalformed
            ))
        );
        assert_eq!(
            record_sent(&profile.database, NODE_A, u64::MAX),
            Err(StoreError::BatchSequence(
                BatchSequenceError::BatchSequenceMalformed
            ))
        );
        assert_eq!(
            profile.database.get(&name).unwrap().unwrap().to_vec(),
            record
        );
    }
}

#[test]
fn a_raise_from_a_stale_read_cannot_lower_what_another_handle_wrote() {
    let profile = Profile::new();
    let other = profile.open_handle();
    record_sent(&profile.database, NODE_A, 3).unwrap();
    // Both handles read 3; the other one raises it to 9 first.
    record_sent(&other, NODE_A, 9).unwrap();

    let late = raise_if(&profile.database, NODE_A, Some(3), 5);

    assert_eq!(
        late,
        Err(StoreError::BatchSequence(
            BatchSequenceError::BatchSequenceChanged
        ))
    );
    assert_eq!(highest_sent(&profile.database, NODE_A), Ok(Some(9)));
}

#[test]
fn a_raise_that_expects_no_record_does_not_overwrite_one_that_appeared() {
    let profile = Profile::new();
    record_sent(&profile.open_handle(), NODE_A, 6).unwrap();

    let late = raise_if(&profile.database, NODE_A, None, 2);

    assert_eq!(
        late,
        Err(StoreError::BatchSequence(
            BatchSequenceError::BatchSequenceChanged
        ))
    );
    assert_eq!(highest_sent(&profile.database, NODE_A), Ok(Some(6)));
}

#[test]
fn a_raise_to_a_sequence_not_above_the_expected_one_writes_nothing() {
    let profile = Profile::new();
    record_sent(&profile.database, NODE_A, 6).unwrap();

    assert_eq!(
        raise_if(&profile.database, NODE_A, Some(6), 6),
        Err(StoreError::BatchSequence(
            BatchSequenceError::BatchSequenceNotHigher
        ))
    );
    assert_eq!(
        raise_if(&profile.database, NODE_A, Some(6), 5),
        Err(StoreError::BatchSequence(
            BatchSequenceError::BatchSequenceNotHigher
        ))
    );
    assert_eq!(highest_sent(&profile.database, NODE_A), Ok(Some(6)));
    raise_if(&profile.database, NODE_A, Some(6), 7).unwrap();
    assert_eq!(highest_sent(&profile.database, NODE_A), Ok(Some(7)));
}
