// SPDX-License-Identifier: AGPL-3.0-only
//! The custody ledger: the frozen layout, the strict reader and its canonical
//! gate, the pruning, the accounting of an answer, the silent nodes and the
//! reading of a node's report. The records are bytes, so most tests need no keys.

use pigeon_proto::directory::{OneTimePrekey, PrekeyBatch};
use pigeon_store::error::{PrekeyError, StoreError};

use super::{
    Answer, CustodyBatch, KEEP_SECONDS, LEDGER_RECORD_NAME, Ledger, NodeCustody, StoredLedger,
    codec, damaged, is_damaged, rejected_ids,
};
use crate::{
    directory::PrekeyReceipt,
    profile::{
        ProfileError,
        pending_publication::{
            PublicationState,
            tests::{disk, publication, publication_at},
        },
    },
};

mod creation;

const PEER: &[u8] = &[0xAA];
const OTHER_PEER: &[u8] = &[0xBB, 0xBB];
const NETWORK: &[u8] = &[0xCC, 0xDD];
const OTHER_NETWORK: &[u8] = b"private";

/// The offset of the flag byte of the first batch in a record of one node whose
/// peer id is `PEER`, with no network, and whose first batch holds one id.
const FLAGS_OFFSET: usize = 1 + 2 + 1 + 1 + 1 + 8 + 2 + 8 + 1 + 4;

fn batch(sequence: u64, ids: &[u32], confirmed: bool) -> CustodyBatch {
    CustodyBatch {
        sequence,
        ids: ids.to_vec(),
        confirmed,
        signed: None,
    }
}

/// A node no step has sent a batch yet.
fn node(peer: &[u8], last_answer: u64, batches: Vec<CustodyBatch>) -> NodeCustody {
    node_in(peer, &[], last_answer, batches)
}

/// A node that the step of `network` last sent a batch.
fn node_in(
    peer: &[u8],
    network: &[u8],
    last_answer: u64,
    batches: Vec<CustodyBatch>,
) -> NodeCustody {
    NodeCustody {
        peer_id: peer.to_vec(),
        network: network.to_vec(),
        last_answer,
        batches,
    }
}

/// A signed batch of the given keys (public data; the bytes need no valid
/// signature to be kept and read back).
fn signed(sequence: u64, ids: &[u32]) -> PrekeyBatch {
    PrekeyBatch {
        account_id: [7; 32],
        device_id: 1,
        sequence,
        one_time_prekeys: ids
            .iter()
            .map(|&id| OneTimePrekey {
                id,
                public_key: [5; 33],
            })
            .collect(),
        signature: [9; 64],
    }
}

fn kept_signed(sequence: u64, ids: &[u32]) -> CustodyBatch {
    CustodyBatch {
        signed: Some(signed(sequence, ids)),
        ..batch(sequence, ids, false)
    }
}

fn answer(sequence: u64, stored: u32, rejected: &[u32], now: u64) -> Answer<'_> {
    Answer {
        peer_id: PEER,
        sequence,
        stored,
        rejected,
        now,
    }
}

fn is_refused(record: &[u8]) -> bool {
    codec::decode(record).is_err_and(|error| is_damaged(&error))
}

/// The record of a ledger the writer would never produce: only the unchecked
/// encoder writes what it is given, the reader is the gate.
fn refused(ledger: &Ledger) -> bool {
    is_refused(&codec::encode_unchecked(ledger).unwrap())
}

#[test]
fn the_layout_is_frozen() {
    let ledger = Ledger::of(vec![node_in(
        PEER,
        NETWORK,
        1000,
        vec![batch(1, &[5, 6], true)],
    )]);
    let expected = [
        &[1u8][..],                      // format
        &[0, 1],                         // one node
        &[1, 0xAA],                      // peer id
        &[2, 0xCC, 0xDD],                // network
        &[0, 0, 0, 0, 0, 0, 0x03, 0xE8], // last answer 1000
        &[0, 1],                         // one batch
        &[0, 0, 0, 0, 0, 0, 0, 1],       // sequence 1
        &[2],                            // two ids
        &[0, 0, 0, 5, 0, 0, 0, 6],       // the ids
        &[1],                            // confirmed, nothing kept
    ]
    .concat();
    assert_eq!(codec::encode(&ledger).unwrap(), expected);
    assert_eq!(codec::decode(&expected).unwrap(), ledger);
}

#[test]
fn a_signed_batch_is_kept_and_read_back_to_the_same_bytes() {
    let ledger = Ledger::of(vec![
        node(
            PEER,
            5,
            vec![batch(1, &[1], true), kept_signed(3, &[10, 11])],
        ),
        node(OTHER_PEER, 6, vec![batch(9, &[20], false)]),
    ]);
    let record = codec::encode(&ledger).unwrap();
    let read = codec::decode(&record).unwrap();
    assert_eq!(read, ledger);
    assert_eq!(codec::encode(&read).unwrap(), record);
    assert_eq!(
        ledger.unconfirmed(PEER).unwrap().signed.as_ref().unwrap(),
        &signed(3, &[10, 11])
    );
    assert!(ledger.unconfirmed(OTHER_PEER).is_none());
}

fn valid_record() -> Vec<u8> {
    codec::encode(&Ledger::of(vec![
        node(PEER, 1000, vec![batch(1, &[5, 6], true)]),
        node(OTHER_PEER, 7, vec![batch(2, &[9], false)]),
    ]))
    .unwrap()
}

#[test]
fn every_prefix_and_every_trailing_byte_of_a_record_is_refused() {
    let record = valid_record();
    assert!(codec::decode(&record).is_ok());
    for len in 0..record.len() {
        assert!(is_refused(&record[..len]), "prefix of {len} bytes");
    }
    let mut longer = record;
    longer.push(0);
    assert!(is_refused(&longer));
}

#[test]
fn a_record_the_writer_would_not_produce_is_refused() {
    let mut other_format = valid_record();
    other_format[0] = 2;
    let no_node = vec![1, 0, 0];
    let no_batch = [&[1u8, 0, 1, 1, 0xAA, 0][..], &[0; 8], &[0, 0]].concat();
    let empty_peer = [
        &[1u8, 0, 1, 0, 0][..],
        &[0; 8],
        &[0, 1],
        &[0; 8],
        &[1],
        &[0, 0, 0, 5],
        &[0],
    ]
    .concat();
    let no_id = [
        &[1u8, 0, 1, 1, 0xAA, 0][..],
        &[0; 8],
        &[0, 1],
        &[0; 8],
        &[0],
        &[0],
    ]
    .concat();
    for record in [other_format, no_node, no_batch, empty_peer, no_id] {
        assert!(is_refused(&record));
    }
}

#[test]
fn nodes_ids_and_sequences_must_be_in_order_and_unique() {
    let unordered_nodes = Ledger::of(vec![
        node(OTHER_PEER, 1, vec![batch(1, &[1], false)]),
        node(PEER, 1, vec![batch(1, &[2], false)]),
    ]);
    let repeated_sequence = Ledger::of(vec![node(
        PEER,
        1,
        vec![batch(1, &[1], false), batch(1, &[2], false)],
    )]);
    let repeated_id = Ledger::of(vec![
        node(PEER, 1, vec![batch(1, &[1], false)]),
        node(OTHER_PEER, 1, vec![batch(1, &[1], false)]),
    ]);
    let repeated_peer = Ledger::of(vec![
        node(PEER, 1, vec![batch(1, &[1], false)]),
        node(PEER, 1, vec![batch(1, &[2], false)]),
    ]);
    let id_zero = Ledger::of(vec![node(PEER, 1, vec![batch(1, &[0], false)])]);
    let id_too_large = Ledger::of(vec![node(PEER, 1, vec![batch(1, &[0x0100_0000], false)])]);
    for ledger in [
        unordered_nodes,
        repeated_peer,
        repeated_sequence,
        repeated_id,
        id_zero,
        id_too_large,
    ] {
        assert!(refused(&ledger), "{ledger:?}");
    }
}

#[test]
fn more_ids_than_the_cap_of_held_keys_are_refused() {
    let ids: Vec<u32> = (1..=101).collect();
    let over = Ledger::of(vec![node(
        PEER,
        1,
        vec![batch(1, &ids[..50], false), batch(2, &ids[50..], false)],
    )]);
    assert!(refused(&over));
    let at_cap = Ledger::of(vec![node(
        PEER,
        1,
        vec![batch(1, &ids[..50], false), batch(2, &ids[50..100], false)],
    )]);
    assert_eq!(
        codec::decode(&codec::encode(&at_cap).unwrap()).unwrap(),
        at_cap
    );
}

#[test]
fn the_flags_and_the_signed_bytes_are_checked() {
    let record = codec::encode(&Ledger::of(vec![node(
        PEER,
        1,
        vec![kept_signed(3, &[10])],
    )]))
    .unwrap();
    assert_eq!(record[FLAGS_OFFSET], 2, "the flag byte of the signed batch");
    // Both flags together, an unknown flag, and no flag with the bytes left.
    for flags in [3u8, 4, 0x80, 0] {
        let mut bad = record.clone();
        bad[FLAGS_OFFSET] = flags;
        assert!(is_refused(&bad), "flags {flags}");
    }
    // The signed bytes of another sequence than the batch.
    let mut other_sequence = batch(3, &[10], false);
    other_sequence.signed = Some(signed(4, &[10]));
    assert!(refused(&Ledger::of(vec![node(
        PEER,
        1,
        vec![other_sequence]
    )])));
    // A length that the record does not hold, and bytes that are no batch.
    let mut missing = record[..FLAGS_OFFSET].to_vec();
    missing.push(2);
    missing.extend_from_slice(&u32::MAX.to_be_bytes());
    assert!(is_refused(&missing));
    let mut garbage = record[..FLAGS_OFFSET].to_vec();
    garbage.push(2);
    garbage.extend_from_slice(&8_u32.to_be_bytes());
    garbage.extend_from_slice(&[0; 8]);
    assert!(is_refused(&garbage));
}

#[test]
fn two_signed_batches_of_one_node_are_refused() {
    let both = Ledger::of(vec![node(
        PEER,
        1,
        vec![kept_signed(1, &[1]), kept_signed(2, &[2])],
    )]);
    assert!(refused(&both));
}

#[test]
fn pruning_drops_ids_batches_and_nodes_that_are_no_longer_held() {
    let ledger = Ledger::of(vec![
        node(PEER, 1, vec![batch(1, &[1, 2], true), batch(2, &[3], true)]),
        node(OTHER_PEER, 1, vec![batch(1, &[4], false)]),
    ]);
    let pruned = ledger.clone().pruned_to(&[2, 3]);
    assert_eq!(pruned.all_ids(), vec![2, 3]);
    assert_eq!(pruned.nodes().len(), 1);
    assert_eq!(ledger.clone().pruned_to(&[]), Ledger::default());
    assert_eq!(ledger.clone().without_ids(&[3, 4]).all_ids(), vec![1, 2]);
    assert!(ledger.without_ids(&[1, 2, 3, 4]).is_empty());
}

#[test]
fn adding_a_batch_is_refused_unless_it_is_new_and_later() {
    let held = Ledger::default()
        .with_batch(PEER, 10, batch(5, &[1, 2], false))
        .unwrap();
    for bad in [
        batch(5, &[3], false),
        batch(4, &[3], false),
        batch(6, &[2], false),
        batch(6, &[], false),
    ] {
        assert!(
            held.clone().with_batch(PEER, 11, bad.clone()).is_err(),
            "{bad:?}"
        );
    }
    let later = held
        .clone()
        .with_batch(PEER, 11, batch(6, &[3], false))
        .unwrap();
    assert_eq!(later.all_ids(), vec![1, 2, 3]);
    // The time of a node is the one of its first batch; a second node sorts in.
    assert_eq!(later.nodes()[0].last_answer, 10);
    let two = later
        .with_batch(&[0x01], 12, batch(1, &[9], false))
        .unwrap();
    assert_eq!(two.nodes()[0].peer_id, vec![0x01]);
}

#[test]
fn only_one_signed_batch_is_kept_per_node() {
    let held = Ledger::default()
        .with_batch(PEER, 1, kept_signed(1, &[1]))
        .unwrap();
    assert!(
        held.clone()
            .with_batch(PEER, 2, kept_signed(2, &[2]))
            .is_err()
    );
    assert!(held.with_batch(OTHER_PEER, 2, kept_signed(1, &[3])).is_ok());
}

#[test]
fn an_answer_confirms_the_batch_and_returns_the_ids_that_left_the_pool() {
    // Five confirmed ids; the node reports 3 stored: the oldest 2 left.
    let ledger = Ledger::of(vec![node(
        PEER,
        1,
        vec![batch(1, &[1, 2, 3], true), batch(2, &[4, 5], false)],
    )]);
    let (after, gone) = ledger.answered(&answer(2, 3, &[], 500));
    assert_eq!(gone, vec![1, 2]);
    assert_eq!(after.all_ids(), vec![3, 4, 5]);
    assert_eq!(after.nodes()[0].last_answer, 500);
    assert!(after.nodes()[0].batches.iter().all(|batch| batch.confirmed));
}

#[test]
fn a_pool_that_holds_every_confirmed_key_loses_none() {
    let ledger = Ledger::of(vec![node(PEER, 1, vec![batch(1, &[1, 2], false)])]);
    let (after, gone) = ledger.answered(&answer(1, 2, &[], 9));
    assert_eq!(gone.len(), 0);
    assert_eq!(after.all_ids(), vec![1, 2]);
    // More stored than confirmed (keys of another device, an older batch).
    let (after, gone) = after.answered(&answer(1, 40, &[], 10));
    assert_eq!(gone.len(), 0);
    assert_eq!(after.all_ids(), vec![1, 2]);
}

#[test]
fn the_rejected_keys_are_not_counted_as_confirmed() {
    let ledger = Ledger::of(vec![node(PEER, 1, vec![batch(1, &[1, 2, 3, 4], false)])]);
    // Two were not added; the pool shows 2 stored: none left.
    let (after, gone) = ledger.answered(&answer(1, 2, &[3, 4], 9));
    assert_eq!(gone.len(), 0);
    assert_eq!(after.all_ids(), vec![1, 2]);
}

#[test]
fn an_unconfirmed_batch_never_makes_an_older_key_leave_early() {
    // The batch 2 is in flight: only batch 1 counts, and 1 stored of 2 shows
    // one gone.
    let ledger = Ledger::of(vec![node(
        PEER,
        1,
        vec![batch(1, &[1, 2], true), batch(2, &[3, 4], false)],
    )]);
    let (after, gone) = ledger.answered(&answer(1, 1, &[], 9));
    assert_eq!(gone, vec![1]);
    assert_eq!(after.all_ids(), vec![2, 3, 4]);
}

#[test]
fn an_answer_at_no_time_stamps_nothing_and_an_unknown_node_changes_nothing() {
    let ledger = Ledger::of(vec![node(PEER, 77, vec![batch(1, &[1, 2, 3], false)])]);
    let (after, gone) = ledger.clone().answered(&answer(1, 0, &[], 0));
    assert_eq!(gone.len(), 0);
    assert_eq!(after.nodes()[0].last_answer, 77);
    assert!(after.nodes()[0].batches[0].confirmed);
    let stranger = Answer {
        peer_id: OTHER_PEER,
        ..answer(1, 0, &[], 5)
    };
    let (same, gone) = ledger.clone().answered(&stranger);
    assert_eq!(gone.len(), 0);
    assert_eq!(same, ledger);
}

#[test]
fn a_node_is_silent_after_exactly_thirty_days_and_a_node_with_no_time_never() {
    let ledger = Ledger::of(vec![
        node_in(PEER, NETWORK, 1000, vec![batch(1, &[1, 2], true)]),
        node_in(OTHER_PEER, NETWORK, 0, vec![batch(1, &[3], true)]),
    ]);
    assert_eq!(ledger.silent_ids(1000 + KEEP_SECONDS - 1, NETWORK).len(), 0);
    assert_eq!(ledger.silent_ids(1000 + KEEP_SECONDS, NETWORK), vec![1, 2]);
    assert_eq!(ledger.silent_ids(u64::MAX, NETWORK), vec![1, 2]);
    // A clock set back is not silence.
    assert_eq!(ledger.silent_ids(5, NETWORK).len(), 0);
}

#[test]
fn a_report_is_read_against_the_batch_it_answers() {
    let receipt = |stored, rejected| PrekeyReceipt { stored, rejected };
    let ids = [1, 2, 3, 4];
    assert_eq!(rejected_ids(receipt(4, 0), &ids), Some(vec![]));
    assert_eq!(rejected_ids(receipt(2, 2), &ids), Some(vec![3, 4]));
    assert_eq!(rejected_ids(receipt(100, 4), &ids), Some(vec![1, 2, 3, 4]));
    // More rejected than sent; fewer stored than kept; more stored than the cap.
    assert_eq!(rejected_ids(receipt(0, 5), &ids), None);
    assert_eq!(rejected_ids(receipt(1, 2), &ids), None);
    assert_eq!(rejected_ids(receipt(101, 0), &ids), None);
    assert_eq!(rejected_ids(receipt(u32::MAX, u32::MAX), &ids), None);
    assert_eq!(rejected_ids(receipt(0, 0), &[]), Some(vec![]));
}

#[test]
fn a_stored_ledger_is_read_pruned_and_written_as_a_swap() {
    let disk = disk();
    let database = &disk.profile.database;
    assert!(
        StoredLedger::read(database, &[1])
            .unwrap()
            .ledger
            .is_empty()
    );
    let ledger = Ledger::of(vec![node(PEER, 1, vec![batch(1, &[1, 2], false)])]);
    let first = StoredLedger::read(database, &[]).unwrap();
    let record = StoredLedger::encoded(&ledger).unwrap();
    database
        .transaction(|transaction| first.write_in(transaction, record.as_deref()))
        .unwrap();
    // A second writer that read before that write is refused.
    assert!(
        database
            .transaction(|transaction| first.write_in(transaction, record.as_deref()))
            .is_err()
    );
    let read = StoredLedger::read(database, &[2]).unwrap();
    assert_eq!(read.ledger.all_ids(), vec![2]);
    // An empty ledger deletes the record.
    let empty = StoredLedger::encoded(&Ledger::default()).unwrap();
    assert!(empty.is_none());
    database
        .transaction(|transaction| read.write_in(transaction, empty.as_deref()))
        .unwrap();
    assert!(database.get(LEDGER_RECORD_NAME).unwrap().is_none());
}

#[test]
fn a_damaged_stored_ledger_is_an_error_and_never_no_record() {
    let disk = disk();
    let database = &disk.profile.database;
    database.put(LEDGER_RECORD_NAME, &[1, 0, 1]).unwrap();
    let error = StoredLedger::read(database, &[1]).err().unwrap();
    assert!(matches!(error, ProfileError::CustodyLedgerMalformed));
    assert!(is_damaged(&error));
    assert!(is_damaged(&damaged()));
}

fn sorted(mut ids: Vec<u32>) -> Vec<u32> {
    ids.sort_unstable();
    ids
}

#[test]
fn keeping_a_publication_writes_the_ledger_entry_of_its_batch() {
    let disk = disk();
    let (pending, private) = publication(&disk.profile);

    disk.profile
        .keep_publication::<ProfileError>(&pending, &private)
        .unwrap();

    let held = sorted(disk.profile.held_one_time_prekey_ids().unwrap());
    let ledger = StoredLedger::read(&disk.profile.database, &held)
        .unwrap()
        .ledger;
    assert_eq!(sorted(ledger.all_ids()), held);
    let kept = &ledger.nodes()[0];
    assert_eq!(kept.peer_id, pending.node_peer_id());
    assert_eq!(kept.batches[0].sequence, pending.batch.sequence);
    assert!(!kept.batches[0].confirmed);
    assert!(
        kept.batches[0].signed.is_none(),
        "the send keeps its own bytes"
    );
}

#[test]
fn keeping_a_publication_over_a_damaged_ledger_writes_nothing() {
    let disk = disk();
    let (pending, private) = publication(&disk.profile);
    disk.profile
        .database
        .put(LEDGER_RECORD_NAME, &[1, 0, 1])
        .unwrap();

    let outcome = disk
        .profile
        .keep_publication::<ProfileError>(&pending, &private);

    assert!(outcome.is_err_and(|error| is_damaged(&error)));
    assert_eq!(disk.profile.held_one_time_prekey_ids().unwrap().len(), 0);
    assert!(matches!(
        disk.profile.publication_state().unwrap(),
        PublicationState::Fresh
    ));
}

#[test]
fn keeping_a_publication_beside_a_held_set_refuses_and_leaves_the_ledger_byte_equal() {
    let disk = disk();
    let (pending, private) = publication(&disk.profile);
    disk.profile
        .keep_publication::<ProfileError>(&pending, &private)
        .unwrap();
    let ledger_before = disk.profile.database.get(LEDGER_RECORD_NAME).unwrap();
    let held_before = sorted(disk.profile.held_one_time_prekey_ids().unwrap());
    let (other, other_private) = publication_at(&disk.profile, 2, 2);

    let outcome = disk
        .profile
        .keep_publication::<ProfileError>(&other, &other_private);

    assert!(matches!(
        outcome,
        Err(ProfileError::Store(StoreError::Prekey(
            PrekeyError::PrivatePrekeysAlreadyHeld
        )))
    ));
    assert_eq!(
        disk.profile.database.get(LEDGER_RECORD_NAME).unwrap(),
        ledger_before,
        "the ledger of the held keys is untouched"
    );
    assert_eq!(
        sorted(disk.profile.held_one_time_prekey_ids().unwrap()),
        held_before
    );
}

#[test]
fn only_the_nodes_of_the_asking_network_are_silent() {
    let ledger = Ledger::of(vec![
        node_in(PEER, NETWORK, 1000, vec![batch(1, &[1], true)]),
        node_in(OTHER_PEER, OTHER_NETWORK, 1000, vec![batch(1, &[2], true)]),
    ]);
    let due = 1000 + KEEP_SECONDS;
    assert_eq!(ledger.silent_ids(due, NETWORK), vec![1]);
    assert_eq!(ledger.silent_ids(due, OTHER_NETWORK), vec![2]);
    assert_eq!(ledger.silent_ids(due, b"a third network").len(), 0);
}

#[test]
fn a_node_no_step_reached_is_never_silent_and_no_network_asks_for_it() {
    let ledger = Ledger::of(vec![node(PEER, 1000, vec![batch(1, &[1], true)])]);
    assert_eq!(ledger.silent_ids(u64::MAX, NETWORK).len(), 0);
    assert_eq!(
        ledger.silent_ids(u64::MAX, &[]).len(),
        0,
        "the empty network"
    );
}

#[test]
fn a_step_attributes_the_entry_of_the_node_it_sends_to_and_no_other() {
    let ledger = Ledger::of(vec![
        node(PEER, 1, vec![batch(1, &[1], true)]),
        node_in(OTHER_PEER, OTHER_NETWORK, 1, vec![batch(1, &[2], true)]),
    ]);
    assert!(ledger.needs_network(PEER, NETWORK));
    assert!(ledger.needs_network(OTHER_PEER, NETWORK), "another network");
    assert!(!ledger.needs_network(OTHER_PEER, OTHER_NETWORK));
    assert!(!ledger.needs_network(b"no entry", NETWORK));

    let attributed = ledger.attributed(PEER, NETWORK);
    assert_eq!(attributed.nodes()[0].network, NETWORK);
    assert_eq!(attributed.nodes()[1].network, OTHER_NETWORK);
    assert!(!attributed.needs_network(PEER, NETWORK));
    assert_eq!(
        attributed.clone().attributed(b"no entry", NETWORK),
        attributed,
        "no entry, no change"
    );
}

#[test]
fn a_new_node_is_unattributed_until_a_step_sends_it_a_batch() {
    let ledger = Ledger::default()
        .with_batch(PEER, 10, batch(5, &[1], false))
        .unwrap();
    assert_eq!(ledger.nodes()[0].network, Vec::<u8>::new());
    assert_eq!(ledger.silent_ids(u64::MAX, NETWORK).len(), 0);
}

#[test]
fn the_network_of_a_node_is_kept_and_read_back_and_over_255_bytes_is_refused() {
    let ledger = Ledger::of(vec![node_in(PEER, NETWORK, 1, vec![batch(1, &[1], true)])]);
    let record = codec::encode(&ledger).unwrap();
    assert_eq!(codec::decode(&record).unwrap(), ledger);
    let too_long = Ledger::of(vec![node_in(
        PEER,
        &[1; 256],
        1,
        vec![batch(1, &[1], true)],
    )]);
    assert!(codec::encode_unchecked(&too_long).is_err());
    assert!(codec::encode(&too_long).is_err());
}

#[test]
fn the_ids_of_a_kept_signed_batch_must_be_a_subsequence_of_its_keys_in_order() {
    let names = |ids: &[u32], keys: &[u32]| {
        let mut with_bytes = batch(3, ids, false);
        with_bytes.signed = Some(signed(3, keys));
        Ledger::of(vec![node(PEER, 1, vec![with_bytes])])
    };
    // All of the keys, in order: fine. A prefix of them too (the batch names
    // the ids that were kept; the signed bytes carry the keys that were sent).
    for ledger in [names(&[10, 11], &[10, 11]), names(&[10], &[10, 11])] {
        assert_eq!(
            codec::decode(&codec::encode(&ledger).unwrap()).unwrap(),
            ledger
        );
    }
    // An id the bytes do not carry, and ids in another order.
    assert!(refused(&names(&[10, 12], &[10, 11])));
    assert!(refused(&names(&[11, 10], &[10, 11])));
}

#[test]
fn a_ledger_the_reader_would_refuse_is_never_written() {
    let unordered = Ledger::of(vec![
        node(OTHER_PEER, 1, vec![batch(1, &[1], false)]),
        node(PEER, 1, vec![batch(1, &[2], false)]),
    ]);
    assert!(codec::encode(&unordered).is_err());
    let error = StoredLedger::encoded(&unordered).unwrap_err();
    assert!(is_damaged(&error));
}
