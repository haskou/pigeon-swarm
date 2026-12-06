// SPDX-License-Identifier: AGPL-3.0-only
//! The highest prekey batch sequence sent to each node in the `SQLCipher`
//! database: it is kept per node peer id, only goes up, survives a
//! restart, and a malformed record or peer id is refused.
//!
//! The database and its keys are real (Argon2id at 256 MiB, a `SQLCipher`
//! file). The store keeps plain numbers here, so no other crypto is involved.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::shared::Profile;
use pigeon_proto::challenge::MAX_NODE_PEER_ID_BYTES;
use pigeon_store::batch_sequence::{
    highest_sent, malformed_record, raise_if, record_sent, replace_malformed,
};
use pigeon_store::error::{BatchSequenceError, StoreError};

const NODE_A: &[u8] = b"a node peer id";
const NODE_B: &[u8] = b"another node peer id";
/// The four shapes the store never writes: another format byte, one byte short,
/// one byte long, empty.
const MALFORMED: [&[u8]; 4] = [
    &[2, 0, 0, 0, 0, 0, 0, 0, 1],
    &[1, 0, 0, 0, 0, 0, 0, 1],
    &[1, 0, 0, 0, 0, 0, 0, 0, 0, 1],
    &[],
];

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
    let other = profile.second_handle();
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
    let other = profile.second_handle();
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
    let handles = [profile.second_handle(), profile.second_handle()];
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
        assert_eq!(
            raise_if(&profile.database, peer_id, None, 1),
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

    for record in MALFORMED {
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
    let other = profile.second_handle();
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
    record_sent(&profile.second_handle(), NODE_A, 6).unwrap();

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

// ---- the recovery of a malformed record ------------------------------------

/// The stored bytes of the record of `node_peer_id`.
fn stored(profile: &Profile, node_peer_id: &[u8]) -> Vec<u8> {
    profile
        .database
        .get(&record_name_of(node_peer_id))
        .unwrap()
        .unwrap()
        .to_vec()
}

fn damage(profile: &Profile, node_peer_id: &[u8], record: &[u8]) {
    profile
        .database
        .put(&record_name_of(node_peer_id), record)
        .unwrap();
}

#[test]
fn a_malformed_record_is_replaced_once_and_the_sequence_only_goes_up_after_it() {
    for record in MALFORMED {
        let mut profile = Profile::new();
        damage(&profile, NODE_A, record);
        let malformed = malformed_record(&profile.database, NODE_A)
            .unwrap()
            .expect("the record is malformed");

        replace_malformed(&profile.database, &malformed, 9).unwrap();

        assert_eq!(highest_sent(&profile.database, NODE_A), Ok(Some(9)));
        assert_eq!(
            replace_malformed(&profile.database, &malformed, 20),
            Err(StoreError::BatchSequence(
                BatchSequenceError::BatchSequenceChanged
            )),
            "it is replaced once"
        );
        assert!(
            malformed_record(&profile.database, NODE_A)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            record_sent(&profile.database, NODE_A, 9),
            Err(StoreError::BatchSequence(
                BatchSequenceError::BatchSequenceNotHigher
            ))
        );
        record_sent(&profile.database, NODE_A, 10).unwrap();
        profile.restart();
        assert_eq!(highest_sent(&profile.database, NODE_A), Ok(Some(10)));
    }
}

#[test]
fn a_valid_record_gives_no_malformed_record_and_stays_byte_for_byte() {
    let profile = Profile::new();
    for sequence in [0, 1, 6, u64::MAX] {
        let record = [&[1], &sequence.to_be_bytes()[..]].concat();
        damage(&profile, NODE_A, &record);

        assert!(
            malformed_record(&profile.database, NODE_A)
                .unwrap()
                .is_none(),
            "{sequence}"
        );

        assert_eq!(stored(&profile, NODE_A), record, "{sequence}");
    }
}

#[test]
fn a_node_without_a_record_gives_no_malformed_record() {
    let profile = Profile::new();

    assert!(
        malformed_record(&profile.database, NODE_A)
            .unwrap()
            .is_none()
    );

    assert_eq!(highest_sent(&profile.database, NODE_A), Ok(None));
}

#[test]
fn a_recovery_from_a_stale_read_cannot_lower_what_another_handle_wrote() {
    let profile = Profile::new();
    let other = profile.second_handle();
    damage(&profile, NODE_A, MALFORMED[0]);
    let stale = malformed_record(&profile.database, NODE_A)
        .unwrap()
        .unwrap();
    let first = malformed_record(&other, NODE_A).unwrap().unwrap();
    replace_malformed(&other, &first, 9).unwrap();

    let late = replace_malformed(&profile.database, &stale, 3);

    assert_eq!(
        late,
        Err(StoreError::BatchSequence(
            BatchSequenceError::BatchSequenceChanged
        ))
    );
    assert_eq!(highest_sent(&profile.database, NODE_A), Ok(Some(9)));
}

#[test]
fn the_recovery_of_one_node_leaves_the_malformed_record_of_another() {
    let profile = Profile::new();
    damage(&profile, NODE_A, MALFORMED[0]);
    damage(&profile, NODE_B, MALFORMED[0]);
    let malformed = malformed_record(&profile.database, NODE_A)
        .unwrap()
        .unwrap();

    replace_malformed(&profile.database, &malformed, 9).unwrap();

    assert_eq!(highest_sent(&profile.database, NODE_A), Ok(Some(9)));
    assert_eq!(stored(&profile, NODE_B), MALFORMED[0]);
}

#[test]
fn a_peer_id_of_no_bytes_or_above_the_cap_gives_no_malformed_record() {
    let profile = Profile::new();
    let too_long = vec![1; MAX_NODE_PEER_ID_BYTES + 1];

    for peer_id in [&[][..], &too_long[..]] {
        assert_eq!(
            malformed_record(&profile.database, peer_id).err(),
            Some(StoreError::BatchSequence(
                BatchSequenceError::NodePeerIdInvalid
            ))
        );
    }
    let at_cap = vec![1; MAX_NODE_PEER_ID_BYTES];
    damage(&profile, &at_cap, MALFORMED[0]);
    assert!(
        malformed_record(&profile.database, &at_cap)
            .unwrap()
            .is_some()
    );
}
