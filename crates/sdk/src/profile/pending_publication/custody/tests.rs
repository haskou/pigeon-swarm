// SPDX-License-Identifier: AGPL-3.0-only
//! The custody ledger as the profile keeps it: the record read pruned to the
//! held keys and written as a swap, a damaged record that is never "no record",
//! and the entry that keeping a publication writes. A real profile on disk; the
//! ledger rules and its layout are tested in `pigeon-core`.

use pigeon_core::registration::custody::{CustodyBatch, Ledger, ListedKeys, NodeCustody};
use pigeon_store::error::{PrekeyError, StoreError};

use super::{LEDGER_RECORD_NAME, StoredLedger, damaged, is_damaged};
use crate::error::StoreCause;
use crate::profile::{
    ProfileError, StoredRecord,
    pending_publication::{
        PublicationState,
        tests::{disk, publication, publication_at},
    },
};

mod creation;

const PEER: &[u8] = &[0xAA];
const OTHER_PEER: &[u8] = &[0xBB, 0xBB];

fn batch(sequence: u64, ids: &[u32], confirmed: bool) -> CustodyBatch {
    CustodyBatch {
        sequence,
        ids: ids.to_vec(),
        confirmed,
        signed: None,
        resent: false,
    }
}

/// A node no step has sent a batch yet.
fn node(peer: &[u8], last_answer: u64, batches: Vec<CustodyBatch>) -> NodeCustody {
    NodeCustody {
        peer_id: peer.to_vec(),
        network: Vec::new(),
        last_answer,
        list: None,
        batches,
    }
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
    assert!(matches!(
        error,
        ProfileError::StoredRecordMalformed(StoredRecord::CustodyLedger)
    ));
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
        Err(ProfileError::Store(StoreCause(StoreError::Prekey(
            PrekeyError::PrivatePrekeysAlreadyHeld
        ))))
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
fn a_ledger_the_rules_refuse_is_never_written_and_is_the_damaged_error() {
    let unordered = Ledger::of(vec![
        node(OTHER_PEER, 1, vec![batch(1, &[1], false)]),
        node(PEER, 1, vec![batch(1, &[2], false)]),
    ]);

    let error = StoredLedger::encoded(&unordered).unwrap_err();

    assert!(is_damaged(&error));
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
    let disk = disk();
    let database = &disk.profile.database;
    database.put(LEDGER_RECORD_NAME, &old).unwrap();

    let error = StoredLedger::read(database, &[5]).err().unwrap();

    assert!(is_damaged(&error));
}

#[test]
fn a_listed_ledger_is_read_pruned_to_the_held_keys_in_its_list_too() {
    let disk = disk();
    let database = &disk.profile.database;
    let listed = Ledger::of(vec![NodeCustody {
        list: Some(ListedKeys {
            sequence: 7,
            ids: vec![20, 21],
        }),
        ..node(
            PEER,
            1000,
            vec![batch(5, &[5, 6], true), batch(9, &[30], false)],
        )
    }]);
    let first = StoredLedger::read(database, &[]).unwrap();
    let record = StoredLedger::encoded(&listed).unwrap();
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
