// SPDX-License-Identifier: AGPL-3.0-only
//! The frozen layout of the custody ledger with a list and a batch sent again,
//! and every refusal of the strict reader that concerns the list and the states
//! (format 2). The records are bytes, so these tests need no keys.

use super::{
    CustodyBatch, LEDGER_RECORD_NAME, Ledger, ListedKeys, NETWORK, PEER, StoredLedger, batch,
    codec, is_damaged, is_refused, kept_resent, kept_signed, node, node_in, refused, signed,
    with_list,
};
use crate::profile::{ProfileError, StoredRecord, pending_publication::tests::disk};

/// A node with a list of `[20, 21]` (as of 7), a confirmed batch and a batch of
/// kept bytes that were sent again.
fn listed_ledger() -> Ledger {
    Ledger::of(vec![with_list(
        node_in(
            PEER,
            NETWORK,
            1000,
            vec![batch(5, &[5, 6], true), kept_resent(9, &[30])],
        ),
        7,
        &[20, 21],
    )])
}

fn listed_record() -> Vec<u8> {
    let bytes = signed(9, &[30]).encode().unwrap();
    [
        &[2u8][..],                      // format
        &[0, 1],                         // one node
        &[1, 0xAA],                      // peer id
        &[2, 0xCC, 0xDD],                // network
        &[0, 0, 0, 0, 0, 0, 0x03, 0xE8], // last answer 1000
        &[2],                            // two listed ids
        &[0, 0, 0, 0, 0, 0, 0, 7],       // listed as of sequence 7
        &[0, 0, 0, 20, 0, 0, 0, 21],     // the listed ids
        &[0, 2],                         // two batches
        &[0, 0, 0, 0, 0, 0, 0, 5],       // sequence 5
        &[2],                            // two ids
        &[0, 0, 0, 5, 0, 0, 0, 6],       // the ids
        &[1],                            // confirmed, nothing kept
        &[0, 0, 0, 0, 0, 0, 0, 9],       // sequence 9
        &[1],                            // one id
        &[0, 0, 0, 30],                  // the id
        &[3],                            // kept, sent again
        &u32::try_from(bytes.len()).unwrap().to_be_bytes(),
        &bytes,
    ]
    .concat()
}

#[test]
fn the_layout_with_a_list_and_a_batch_sent_again_is_frozen() {
    let record = listed_record();
    assert_eq!(codec::encode(&listed_ledger()).unwrap(), record);
    assert_eq!(codec::decode(&record).unwrap(), listed_ledger());
}

#[test]
fn every_prefix_and_every_trailing_byte_of_a_record_with_a_list_is_refused() {
    let record = listed_record();
    for len in 0..record.len() {
        assert!(is_refused(&record[..len]), "prefix of {len} bytes");
    }
    let mut longer = record;
    longer.push(0);
    assert!(is_refused(&longer));
}

#[test]
fn a_node_may_hold_a_list_and_no_batch() {
    let ledger = Ledger::of(vec![with_list(
        node(PEER, 5, Vec::new()),
        u64::MAX - 1,
        &[1, 0x00FF_FFFF],
    )]);
    let record = codec::encode(&ledger).unwrap();
    assert_eq!(codec::decode(&record).unwrap(), ledger);
}

#[test]
fn a_list_sequence_of_zero_or_of_the_largest_number_is_refused() {
    for sequence in [0, u64::MAX] {
        let ledger = Ledger::of(vec![with_list(node(PEER, 1, Vec::new()), sequence, &[1])]);
        assert!(refused(&ledger), "sequence {sequence}");
        assert!(codec::encode(&ledger).is_err(), "sequence {sequence}");
    }
    for sequence in [1, 2, u64::MAX - 1] {
        let ledger = Ledger::of(vec![with_list(node(PEER, 1, Vec::new()), sequence, &[1])]);
        assert!(!refused(&ledger), "sequence {sequence}");
    }
}

#[test]
fn a_listed_id_outside_the_range_is_refused() {
    for id in [0, 0x0100_0000, u32::MAX] {
        let ledger = Ledger::of(vec![with_list(node(PEER, 1, Vec::new()), 3, &[1, id])]);
        assert!(refused(&ledger), "id {id}");
        assert!(codec::encode(&ledger).is_err(), "id {id}");
    }
}

#[test]
fn an_id_repeated_in_the_list_or_between_lists_and_batches_is_refused() {
    let in_the_list = with_list(node(PEER, 1, Vec::new()), 3, &[4, 4]);
    let with_its_batch = with_list(node(PEER, 1, vec![batch(1, &[4], true)]), 3, &[4]);
    let with_another_batch = [
        with_list(node(PEER, 1, Vec::new()), 3, &[4]),
        node(&[0xBB], 1, vec![batch(1, &[4], true)]),
    ];
    let with_another_list = [
        with_list(node(PEER, 1, Vec::new()), 3, &[4]),
        with_list(node(&[0xBB], 1, Vec::new()), 3, &[4]),
    ];
    for ledger in [
        Ledger::of(vec![in_the_list]),
        Ledger::of(vec![with_its_batch]),
        Ledger::of(with_another_batch.to_vec()),
        Ledger::of(with_another_list.to_vec()),
    ] {
        assert!(refused(&ledger), "{ledger:?}");
        assert!(codec::encode(&ledger).is_err(), "{ledger:?}");
    }
}

#[test]
fn the_cap_of_held_ids_counts_the_lists_and_the_batches_together() {
    let ids: Vec<u32> = (1..=101).collect();
    let over = Ledger::of(vec![with_list(
        node(PEER, 1, vec![batch(1, &ids[..50], true)]),
        3,
        &ids[50..],
    )]);
    assert!(refused(&over), "101 ids");
    assert!(codec::encode(&over).is_err());
    let at_cap = Ledger::of(vec![with_list(
        node(PEER, 1, vec![batch(1, &ids[..50], true)]),
        3,
        &ids[50..100],
    )]);
    assert_eq!(
        codec::decode(&codec::encode(&at_cap).unwrap()).unwrap(),
        at_cap
    );
}

#[test]
fn a_list_of_no_ids_is_never_written() {
    let empty = Ledger::of(vec![with_list(
        node(PEER, 1, vec![batch(1, &[1], true)]),
        3,
        &[],
    )]);
    assert!(codec::encode(&empty).is_err());
}

#[test]
fn a_node_with_no_batch_and_no_list_is_never_written_and_never_read() {
    let ledger = Ledger::of(vec![node(PEER, 1, Vec::new())]);
    assert!(refused(&ledger));
    assert!(codec::encode(&ledger).is_err());
}

#[test]
fn a_kept_batch_and_a_batch_sent_again_of_one_node_are_refused() {
    let ledger = Ledger::of(vec![node(
        PEER,
        1,
        vec![kept_signed(1, &[1]), kept_resent(2, &[2])],
    )]);
    assert!(refused(&ledger));
    assert!(codec::encode(&ledger).is_err());
}

#[test]
fn a_record_of_the_old_format_is_damaged_and_never_no_record() {
    let old = [
        &[1u8, 0, 1, 1, 0xAA, 0][..],
        &[0; 8],
        &[0, 1],
        &[0, 0, 0, 0, 0, 0, 0, 1],
        &[1],
        &[0, 0, 0, 5],
        &[1],
    ]
    .concat();
    assert!(is_refused(&old));
    let disk = disk();
    let database = &disk.profile.database;
    database.put(LEDGER_RECORD_NAME, &old).unwrap();
    let error = StoredLedger::read(database, &[5]).err().unwrap();
    assert!(matches!(
        error,
        ProfileError::StoredRecordMalformed(StoredRecord::CustodyLedger)
    ));
    assert!(is_damaged(&error));
}

#[test]
fn a_listed_ledger_is_read_pruned_to_the_held_keys_in_its_list_too() {
    let disk = disk();
    let database = &disk.profile.database;
    let first = StoredLedger::read(database, &[]).unwrap();
    let record = StoredLedger::encoded(&listed_ledger()).unwrap();
    database
        .transaction(|transaction| first.write_in(transaction, record.as_deref()))
        .unwrap();

    let read = StoredLedger::read(database, &[21, 5, 30]).unwrap();

    let node = &read.ledger.nodes()[0];
    assert_eq!(
        node.list,
        Some(ListedKeys {
            sequence: 7,
            ids: vec![21]
        })
    );
    assert_eq!(
        node.batches
            .iter()
            .map(|batch| batch.ids.clone())
            .collect::<Vec<_>>(),
        vec![vec![5], vec![30]]
    );
}

#[test]
fn the_kept_batch_with_its_state_is_the_one_that_unconfirmed_names() {
    let ledger = listed_ledger();
    let kept: &CustodyBatch = ledger.unconfirmed(PEER).unwrap();
    assert!(kept.resent);
    assert_eq!(kept.signed.as_ref().unwrap(), &signed(9, &[30]));
}
