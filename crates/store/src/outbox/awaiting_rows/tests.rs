// SPDX-License-Identifier: AGPL-3.0-only
//! The rows only the unit tests can plant: an awaiting name or value that is not canonical is
//! never returned and is deleted by the read of its address, but a value whose only fault is the
//! form of its key is deleted there only once its copy is due; an awaiting name that no account
//! owns is deleted by the account listing, and an account drop deletes it with no finished
//! record.

use pigeon_core::outbox::attempt::Attempt;
use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_core::outbox::state::{Admission, DeliveryState, DropReason, Trigger};
use pigeon_core::outbox::timing::AckWait;
use pigeon_crypto::account::AccountId;
use pigeon_crypto::mothers;
use pigeon_crypto::session::record::SessionRecordAddress;
use pigeon_crypto::work_count;

use super::{AwaitingOfAddress, awaiting_of_address, holds_due_awaiting, make_due_in};
use crate::database::{Database, RawRecords};
use crate::error::{OutboxError, StoreError};
use crate::outbox::history_hold::{HistoryHold, history_hold_in};
use crate::outbox::names::awaiting_name;
use crate::outbox::test_support::{Profile, account, address_of, id};
use crate::outbox::{
    PruneRun, QueuedCopy, Route, SealedBlob, StateBaseKey, awaiting_record, drop_history_gone_in,
    drop_queued_for_account, enqueue_in, finish_in, left_of_account, queued_accounts,
    states_of_copies,
};

const NOW: u64 = 1_800_000_000;

/// When a copy of [`awaiting`] is due: the wait of 72 hours after a node took it.
const DUE: u64 = NOW + 1 + 72 * 3600;

fn due_at(database: &Database, address: &SessionRecordAddress, now: u64) -> AwaitingOfAddress {
    awaiting_of_address(database, address, &OutboxSettings::default(), now).unwrap()
}

fn holds_due_at(database: &Database, address: &SessionRecordAddress, now: u64) -> bool {
    holds_due_awaiting(database, address, &[1], &OutboxSettings::default(), now).unwrap()
}

/// Queues message copy `byte` for `address` and has a node take it: one awaiting row.
fn awaiting(database: &Database, address: &SessionRecordAddress, byte: u8) {
    awaiting_taken_at(database, address, byte, NOW + 1);
}

/// [`awaiting`] for a copy that a node takes at `at`.
fn awaiting_taken_at(database: &Database, address: &SessionRecordAddress, byte: u8, at: u64) {
    let copy = QueuedCopy::new(
        id(byte),
        NOW,
        Route::Mailbox { network: vec![1] },
        Attempt::First { history_index: 3 },
        SealedBlob::for_tests(&[1, 2, 3]),
    )
    .unwrap();
    let settings = OutboxSettings::default();
    database
        .transaction(|transaction| {
            enqueue_in(transaction, &settings, address, &copy, Admission::Message)?;
            finish_in(
                transaction,
                &settings,
                address,
                &id(byte),
                Trigger::NodeAccepted,
                at,
            )
        })
        .unwrap();
}

fn awaiting_names(database: &Database) -> Vec<String> {
    database.names_with_prefix("outbox.s.v1.").unwrap()
}

#[test]
fn the_read_of_an_address_returns_its_due_canonical_records_in_name_order() {
    let profile = Profile::new();
    let device = address_of(1, mothers::device_auth_public_key());
    let other = address_of(2, mothers::device_auth_public_key());
    for byte in [9, 2] {
        awaiting(&profile.database, &device, byte);
    }
    awaiting(&profile.database, &other, 5);

    let read = due_at(&profile.database, &device, DUE);

    let ids: Vec<_> = read.records.iter().map(|record| *record.id()).collect();
    assert_eq!(ids, [id(2), id(9)]);
    assert_eq!(read.malformed_deleted, 0);
    assert_eq!(awaiting_names(&profile.database).len(), 3);
}

#[test]
fn a_row_that_is_not_the_record_its_name_says_is_deleted_by_the_read_of_its_address_due_or_not() {
    let profile = Profile::new();
    let device = address_of(1, mothers::device_auth_public_key());
    awaiting(&profile.database, &device, 1);
    let honest = awaiting_name(&device, &id(1));
    let value = profile.database.get(&honest).unwrap().unwrap().to_vec();
    let other_id = awaiting_name(&device, &id(2));
    let short = awaiting_name(&device, &id(3));
    let not_hex = format!("outbox.s.v1.{}.not-an-id", device.as_str());
    RawRecords::put(&profile.database, &other_id, &value).unwrap();
    RawRecords::put(&profile.database, &short, &value[..20]).unwrap();
    RawRecords::put(&profile.database, &not_hex, &value).unwrap();

    let read = due_at(&profile.database, &device, NOW);
    assert_eq!((read.records.len(), read.malformed_deleted), (0, 3));
    RawRecords::put(&profile.database, &short, &value[..20]).unwrap();
    let read = due_at(&profile.database, &device, DUE);

    assert_eq!(read.records.len(), 1);
    assert_eq!(read.records[0].id(), &id(1));
    assert_eq!(read.malformed_deleted, 1);
    assert_eq!(awaiting_names(&profile.database), [honest]);
}

/// Where the key stands in the value of a row.
const KEY: usize = 42;

/// The copy `byte` of `address`, whose stored key becomes a second encoding of the same point:
/// only a writer that holds the database key makes such a row.
fn damage_the_key(database: &Database, address: &SessionRecordAddress, byte: u8) {
    let name = awaiting_name(address, &id(byte));
    let mut value = database.get(&name).unwrap().unwrap().to_vec();
    value[KEY + 32] |= 0x80;
    RawRecords::put(database, &name, &value).unwrap();
}

/// What the four reads of the awaiting rows of an account that give out no key say of copies 1 to
/// 3, the last one the drop of the conversation, rolled back so that the rows stay: the states, the
/// times what is left holds, the hold of the history, and the finished rows of the drop.
type WithoutKey = (Vec<Option<DeliveryState>>, Vec<AckWait>, HistoryHold, usize);

fn reads_without_a_key(database: &Database, account: &AccountId) -> WithoutKey {
    let states = states_of_copies(database, &[id(1), id(2), id(3)]).unwrap();
    let left = left_of_account(database, account).unwrap();
    let mut run = PruneRun::new(OutboxSettings::default(), NOW);
    let hold = history_hold_in(database, account, &mut run).unwrap();
    let mut dropped = 0;
    let rolled_back = database.transaction(|transaction| {
        drop_history_gone_in(transaction, &OutboxSettings::default(), account, NOW)?;
        dropped = RawRecords::names_with_prefix(transaction, "outbox.t.v1.")?.len();
        Err::<(), _>(StoreError::StorageMissingOrPresent)
    });
    assert_eq!(rolled_back, Err(StoreError::StorageMissingOrPresent));
    (
        states.into_iter().map(Result::unwrap).collect(),
        left.awaiting.iter().map(|copy| copy.wait).collect(),
        hold,
        dropped,
    )
}

#[test]
fn only_a_read_that_gives_out_the_state_of_a_copy_checks_its_key_and_only_of_a_due_copy() {
    let profile = Profile::new();
    let database = &profile.database;
    let device = address_of(1, mothers::device_auth_public_key());
    for (byte, at) in [(1, NOW), (2, NOW), (3, NOW + 1)] {
        awaiting_taken_at(database, &device, byte, at);
    }
    let due_of_two = NOW + 72 * 3600;
    // Made before the count starts: the keys of the account are checked too.
    let account = account();

    work_count::reset();
    let (states, left, hold, dropped) = reads_without_a_key(database, &account);
    assert!(holds_due_at(database, &device, due_of_two));
    let without = work_count::take().canonical_key_checks;
    let none_due = due_at(database, &device, due_of_two - 1).records.len();
    let checks_of_none = work_count::take().canonical_key_checks;
    let due = due_at(database, &device, due_of_two).records.len();
    let checks_of_due = work_count::take().canonical_key_checks;

    assert_eq!((states.len(), left.len(), dropped), (3, 3, 3));
    assert_eq!((hold.unfinished_copy, hold.floor), (false, Some(3)));
    assert_eq!(without, 0);
    assert_eq!((none_due, checks_of_none), (0, 0));
    assert_eq!((due, checks_of_due), (2, 2));
}

#[test]
fn a_record_whose_key_is_not_canonical_reads_as_a_good_one_until_it_is_due_and_is_then_deleted() {
    let profile = Profile::new();
    let database = &profile.database;
    let device = address_of(1, mothers::device_auth_public_key());
    for byte in [1, 2, 3] {
        awaiting(database, &device, byte);
    }
    let good = reads_without_a_key(database, &account());

    damage_the_key(database, &device, 2);

    assert_eq!(reads_without_a_key(database, &account()), good);
    assert_eq!(
        awaiting_record(database, &device, &id(2)),
        Err(OutboxError::RecordMalformed.into())
    );
    let early = due_at(database, &device, DUE - 1);
    assert_eq!((early.records.len(), early.malformed_deleted), (0, 0));
    assert!(!holds_due_at(database, &device, DUE - 1));
    assert_eq!(
        awaiting_names(database).len(),
        3,
        "it stays until it is due"
    );
    assert!(holds_due_at(database, &device, DUE));
    let due = due_at(database, &device, DUE);
    let ids: Vec<_> = due.records.iter().map(|record| *record.id()).collect();
    assert_eq!((ids, due.malformed_deleted), (vec![id(1), id(3)], 1));
    assert_eq!(awaiting_names(database).len(), 2);
}

#[test]
fn an_account_that_has_only_a_copy_awaiting_its_acknowledgement_is_listed() {
    let profile = Profile::new();
    let device = address_of(1, mothers::device_auth_public_key());
    awaiting(&profile.database, &device, 1);

    let held = queued_accounts(&profile.database).unwrap();

    assert_eq!((held.malformed_deleted, held.len()), (0, 1));
}

#[test]
fn an_awaiting_name_that_no_account_owns_is_deleted_by_the_account_listing() {
    let profile = Profile::new();
    let device = address_of(1, mothers::device_auth_public_key());
    awaiting(&profile.database, &device, 1);
    RawRecords::put(&profile.database, "outbox.s.v1.not-an-address.01", b"x").unwrap();

    let held = queued_accounts(&profile.database).unwrap();

    assert_eq!((held.malformed_deleted, held.len()), (1, 1));
    assert_eq!(awaiting_names(&profile.database).len(), 1);
}

#[test]
fn an_account_drop_deletes_an_awaiting_row_that_is_not_canonical_with_no_finished_record() {
    let profile = Profile::new();
    let device = address_of(1, mothers::device_auth_public_key());
    awaiting(&profile.database, &device, 1);
    let junk = format!("outbox.s.v1.{}.not-an-id", device.as_str());
    RawRecords::put(&profile.database, &junk, b"junk").unwrap();

    let removed = profile.database.transaction(|transaction| {
        drop_queued_for_account(
            transaction,
            &OutboxSettings::default(),
            &account(),
            DropReason::AccountSealed,
            NOW + 5,
        )
    });

    assert_eq!(removed, Ok(2));
    assert_eq!(awaiting_names(&profile.database), Vec::<String>::new());
    assert_eq!(
        profile
            .database
            .names_with_prefix("outbox.t.v1.")
            .unwrap()
            .len(),
        1,
        "the honest copy has its finished record, the junk row has none"
    );
}

/// Writes `bytes` at `at` into the awaiting row of copy `byte` of `address`.
fn plant_at(
    database: &Database,
    address: &SessionRecordAddress,
    byte: u8,
    at: usize,
    bytes: &[u8],
) {
    let name = awaiting_name(address, &id(byte));
    let mut value = database.get(&name).unwrap().unwrap().to_vec();
    value[at..at + bytes.len()].copy_from_slice(bytes);
    RawRecords::put(database, &name, &value).unwrap();
}

/// Every outbox row, by name.
fn outbox_rows(database: &Database) -> Vec<(String, Vec<u8>)> {
    let mut names = database.names_with_prefix("outbox.").unwrap();
    names.sort();
    names
        .into_iter()
        .map(|name| {
            let value = database.get(&name).unwrap().unwrap().to_vec();
            (name, value)
        })
        .collect()
}

#[test]
fn only_the_first_round_copies_of_the_address_on_the_named_state_and_network_become_due() {
    /// Where the attempt byte and the due time stand in the value of a row.
    const ATTEMPT: usize = 17;
    const DUE_TIME: std::ops::Range<usize> = 26..34;
    let moment = NOW + 3600;
    let other_state = mothers::device_auth_public_key().serialize();
    for (named, expected) in [
        (None, [1, 2, 6].as_slice()),
        (Some(SealedBlob::for_tests(&[]).state), &[1]),
        (Some(StateBaseKey::from_bytes(&other_state).unwrap()), &[2]),
    ] {
        let profile = Profile::new();
        let database = &profile.database;
        let device = address_of(1, mothers::device_auth_public_key());
        let other_device = address_of(2, mothers::device_auth_public_key());
        for byte in 1..=4 {
            awaiting(database, &device, byte);
        }
        awaiting(database, &other_device, 1);
        plant_at(database, &device, 2, KEY, &other_state);
        plant_at(database, &device, 3, ATTEMPT, &[2]);
        // Copy 4 is due already, and its due time stays.
        plant_at(database, &device, 4, DUE_TIME.start, &moment.to_be_bytes());
        // Copy 6 is on the state of copy 1 and was sent in another network.
        awaiting(database, &device, 6);
        plant_at(database, &device, 6, KEY + 33 + 1, &[2]);
        let queued = QueuedCopy::new(
            id(9),
            NOW,
            Route::Mailbox { network: vec![1] },
            Attempt::First { history_index: 4 },
            SealedBlob::for_tests(&[1]),
        )
        .unwrap();
        let settings = OutboxSettings::default();
        database
            .transaction(|transaction| {
                enqueue_in(transaction, &settings, &device, &queued, Admission::Message)
            })
            .unwrap();
        RawRecords::put(database, &awaiting_name(&device, &id(5)), b"junk").unwrap();
        let mut wanted = outbox_rows(database);
        for byte in expected {
            let name = awaiting_name(&device, &id(*byte));
            let row = wanted.iter_mut().find(|(row, _)| *row == name).unwrap();
            row.1[DUE_TIME].copy_from_slice(&moment.to_be_bytes());
        }

        work_count::reset();
        database
            .transaction(|transaction| {
                let of = named.as_ref().map(|state| (state, [1].as_slice()));
                make_due_in(transaction, &device, of, moment)?;
                // Once more a second later: a copy that is due keeps its due time.
                make_due_in(transaction, &device, of, moment + 1)
            })
            .unwrap();

        assert_eq!(work_count::take().canonical_key_checks, 0);
        assert!(outbox_rows(database) == wanted, "due: {expected:?}");
    }
}

#[test]
fn a_due_copy_is_held_in_its_own_network_alone() {
    let profile = Profile::new();
    let device = address_of(1, mothers::device_auth_public_key());
    awaiting(&profile.database, &device, 1);
    let settings = OutboxSettings::default();
    let holds = |network: &[u8], now| {
        holds_due_awaiting(&profile.database, &device, network, &settings, now).unwrap()
    };

    assert!(holds(&[1], DUE));
    assert!(!holds(&[1], DUE - 1));
    assert!(!holds(&[2], DUE));
}

#[test]
fn a_move_that_rolls_back_makes_no_copy_due() {
    let profile = Profile::new();
    let device = address_of(1, mothers::device_auth_public_key());
    awaiting(&profile.database, &device, 1);
    let before = outbox_rows(&profile.database);

    let rolled_back = profile.database.transaction(|transaction| {
        make_due_in(transaction, &device, None, NOW + 2)?;
        Err::<(), _>(StoreError::StorageMissingOrPresent)
    });

    assert_eq!(rolled_back, Err(StoreError::StorageMissingOrPresent));
    assert_eq!(outbox_rows(&profile.database), before);
}
