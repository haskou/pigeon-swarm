// SPDX-License-Identifier: AGPL-3.0-only
//! The rows only a unit test can plant under the names that the by-id read
//! scans: a queued value that is not the copy of its name, an awaiting or a
//! finished record that is not canonical is an error (for the awaiting record
//! also in every other read and in the acknowledgement), a name that is not
//! canonical is no copy.

use std::sync::Arc;

use pigeon_core::outbox::attempt::Attempt;
use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_core::outbox::state::{Admission, CopyKind, FailureReason, Round, Trigger};
use pigeon_crypto::mothers;
use pigeon_crypto::session::record::SessionRecordAddress;

use super::*;
use crate::database::Tables;
use crate::database::conformance::recording::{CallLog, Recording, operations};
use crate::database::conformance::{MemoryStore, Planting};
use crate::error::OutboxError;
use crate::outbox::names::{awaiting_name, pending_name, queued_name, terminal_name};
use crate::outbox::test_support::{Profile, address_of, id};
use crate::outbox::{
    PendingCopy, QueuedCopy, Route, SealedBlob, acknowledge_in, awaiting_record, delivery_state,
    enqueue_in, finish_in, keep_pending_in,
};

const NOW: u64 = 1_800_000_000;

fn finished_sent(profile: &Profile, byte: u8) -> String {
    let address = address_of(1, mothers::device_auth_public_key());
    let settings = pigeon_core::outbox::settings::OutboxSettings::default();
    let copy = QueuedCopy::new(
        id(byte),
        NOW,
        Route::Mailbox { network: vec![1] },
        Attempt::Control,
        SealedBlob::for_tests(&[1, 2, 3]),
    )
    .unwrap();
    profile
        .database
        .transaction(|transaction| {
            enqueue_in(transaction, &settings, &address, &copy, Admission::Control)?;
            finish_in(
                transaction,
                &settings,
                &address,
                &id(byte),
                Trigger::NodeAccepted,
                NOW,
            )
        })
        .unwrap();
    terminal_name(&address, &id(byte))
}

#[test]
fn a_finished_record_that_is_not_the_canonical_one_of_its_name_is_an_error() {
    let profile = Profile::new();
    let name = finished_sent(&profile, 7);
    let sent = RawRecords::get(&profile.database, &name)
        .unwrap()
        .unwrap()
        .to_vec();
    let mut trailing = sent.clone();
    trailing.push(0);
    let mut other_id = sent;
    other_id[1] ^= 0xFF;
    for (what, value) in [
        ("a trailing byte", trailing),
        ("the id of another copy", other_id),
        ("an empty value", Vec::new()),
    ] {
        RawRecords::put(&profile.database, &name, &value).unwrap();
        assert!(
            matches!(
                state_of_copy(&profile.database, &id(7)),
                Err(StoreError::Outbox(OutboxError::RecordMalformed))
            ),
            "{what}"
        );
    }
}

#[test]
fn a_name_that_is_not_canonical_names_no_copy() {
    let profile = Profile::new();
    let name = finished_sent(&profile, 7);
    let value = RawRecords::get(&profile.database, &name).unwrap().unwrap();
    let (stem, _) = name.rsplit_once('.').unwrap();
    let (address_stem, _) = stem.rsplit_once('.').unwrap();
    RawRecords::delete(&profile.database, &name).unwrap();
    let address = address_of(1, mothers::device_auth_public_key());
    let queued = queued_name(&address, 0, CopyKind::Control, &id(8));
    for planted in [
        format!("{address_stem}.05.{}", "07".repeat(16)),
        format!("{stem}.{}", "07".repeat(15)),
        format!("outbox.t.v1.short.{}", "07".repeat(16)),
    ] {
        RawRecords::put(&profile.database, &planted, &value).unwrap();
    }
    RawRecords::put(&profile.database, &format!("{queued}.x"), &value).unwrap();

    for byte in [7, 8] {
        assert_eq!(state_of_copy(&profile.database, &id(byte)).unwrap(), None);
    }
}

fn malformed<T>(read: &Result<T, StoreError>) -> bool {
    matches!(read, Err(StoreError::Outbox(OutboxError::RecordMalformed)))
}

#[test]
fn an_awaiting_record_that_is_not_the_canonical_one_of_its_name_is_an_error_in_every_read() {
    let address = address_of(1, mothers::device_auth_public_key());
    let settings = pigeon_core::outbox::settings::OutboxSettings::default();
    let text = QueuedCopy::new(
        id(9),
        NOW,
        Route::Mailbox { network: vec![1] },
        Attempt::First { history_index: 4 },
        SealedBlob::for_tests(&[1, 2, 3]),
    )
    .unwrap();
    let profile = Profile::new();
    profile
        .database
        .transaction(|transaction| {
            enqueue_in(transaction, &settings, &address, &text, Admission::Message)?;
            finish_in(
                transaction,
                &settings,
                &address,
                &id(9),
                Trigger::NodeAccepted,
                NOW,
            )
        })
        .unwrap();
    let name = awaiting_name(&address, &id(9));
    let good = RawRecords::get(&profile.database, &name)
        .unwrap()
        .unwrap()
        .to_vec();
    let mut trailing = good.clone();
    trailing.push(0);
    let mut other_id = good.clone();
    other_id[1] ^= 0xFF;
    let mut control = good;
    control[1 + 16] = 0x00;
    control[1 + 16 + 1 + 1 + 8..].fill(0);

    for (what, value) in [
        ("a trailing byte", trailing),
        ("the id of another copy", other_id),
        ("a control attempt", control),
    ] {
        RawRecords::put(&profile.database, &name, &value).unwrap();
        let acknowledged = profile.database.transaction(|transaction| {
            acknowledge_in(transaction, &settings, &address, &id(9), NOW + 1)
        });

        assert!(
            malformed(&awaiting_record(&profile.database, &address, &id(9))),
            "{what}"
        );
        assert!(
            malformed(&delivery_state(&profile.database, &address, &id(9))),
            "{what}"
        );
        assert!(
            malformed(&state_of_copy(&profile.database, &id(9))),
            "{what}"
        );
        assert!(malformed(&acknowledged), "{what}");
    }
}

#[test]
fn a_queued_or_pending_copy_is_read_from_its_name_and_its_value_is_never_read() {
    let address = address_of(1, mothers::device_auth_public_key());
    let settings = OutboxSettings::default();
    let profile = Profile::new();
    profile
        .database
        .transaction(|transaction| {
            enqueue_in(
                transaction,
                &settings,
                &address,
                &control(6),
                Admission::Control,
            )?;
            keep_pending_in(
                transaction,
                &settings,
                &[(
                    address.clone(),
                    PendingCopy::new(id(7), NOW, 0, vec![1]).unwrap(),
                )],
            )
        })
        .unwrap();
    let queued = queued_name(&address, 0, CopyKind::Control, &id(6));
    let pending = pending_name(&address, 0, &id(7));

    for name in [&queued, &pending] {
        RawRecords::put(&profile.database, name, &[0xEE; 3]).unwrap();
    }

    assert_eq!(
        state_of_copy(&profile.database, &id(6)).unwrap(),
        Some(DeliveryState::Queued(CopyKind::Control))
    );
    assert_eq!(
        state_of_copy(&profile.database, &id(7)).unwrap(),
        Some(DeliveryState::Pending)
    );
}

/// The writes of the batch fixture: a copy of `id` for `address` under
/// `admission`, then `trigger` on it when one is given, in one transaction.
fn queue_then(
    profile: &Profile,
    address: &SessionRecordAddress,
    copy: &QueuedCopy,
    admission: Admission,
    trigger: Option<Trigger>,
) {
    let settings = OutboxSettings::default();
    profile
        .database
        .transaction(|transaction| {
            enqueue_in(transaction, &settings, address, copy, admission)?;
            match trigger {
                Some(trigger) => {
                    finish_in(transaction, &settings, address, copy.id(), trigger, NOW)
                }
                None => Ok(()),
            }
        })
        .unwrap();
}

fn control(byte: u8) -> QueuedCopy {
    QueuedCopy::new(
        id(byte),
        NOW,
        Route::Mailbox { network: vec![1] },
        Attempt::Control,
        SealedBlob::for_tests(&[1, 2, 3]),
    )
    .unwrap()
}

fn text(byte: u8) -> QueuedCopy {
    QueuedCopy::new(
        id(byte),
        NOW,
        Route::Mailbox { network: vec![1] },
        Attempt::First {
            history_index: u64::from(byte),
        },
        SealedBlob::for_tests(&[1, 2, 3]),
    )
    .unwrap()
}

fn keep(profile: &Profile, address: &SessionRecordAddress, byte: u8) {
    let settings = OutboxSettings::default();
    let pending = PendingCopy::new(id(byte), NOW, u64::from(byte), vec![1]).unwrap();
    profile
        .database
        .transaction(|transaction| {
            keep_pending_in(transaction, &settings, &[(address.clone(), pending)])
        })
        .unwrap();
}

/// The value under `name` with the first byte of its message id flipped: a
/// record that is not the canonical one of its name.
fn plant_other_id(profile: &Profile, name: &str) {
    let mut value = RawRecords::get(&profile.database, name)
        .unwrap()
        .unwrap()
        .to_vec();
    value[1] ^= 0xFF;
    RawRecords::put(&profile.database, name, &value).unwrap();
}

/// The rows of the batch test: ids 1 to 7 one in each state, ids 10 to 13 a
/// malformed record of each family, a planted name that is not canonical for
/// id 14, id 15 queued and finished and id 16 pending and queued (at two
/// devices).
fn every_family() -> Profile {
    let profile = Profile::new();
    let first = address_of(1, mothers::device_auth_public_key());
    let second = address_of(2, mothers::device_auth_public_key());
    keep(&profile, &first, 1);
    queue_then(&profile, &first, &control(2), Admission::Control, None);
    queue_then(&profile, &first, &text(3), Admission::Message, None);
    queue_then(
        &profile,
        &second,
        &text(4),
        Admission::Message,
        Some(Trigger::NodeAccepted),
    );
    queue_then(
        &profile,
        &second,
        &control(5),
        Admission::Control,
        Some(Trigger::NodeAccepted),
    );
    queue_then(
        &profile,
        &second,
        &text(6),
        Admission::Message,
        Some(Trigger::NodeAccepted),
    );
    let settings = OutboxSettings::default();
    profile
        .database
        .transaction(|transaction| acknowledge_in(transaction, &settings, &second, &id(6), NOW))
        .unwrap();
    queue_then(
        &profile,
        &second,
        &control(7),
        Admission::Control,
        Some(Trigger::AgeLimit),
    );
    keep(&profile, &first, 10);
    plant_other_id(&profile, &pending_name(&first, 1, &id(10)));
    queue_then(&profile, &first, &control(11), Admission::Control, None);
    plant_other_id(
        &profile,
        &queued_name(&first, 2, CopyKind::Control, &id(11)),
    );
    queue_then(
        &profile,
        &second,
        &text(12),
        Admission::Message,
        Some(Trigger::NodeAccepted),
    );
    plant_other_id(&profile, &awaiting_name(&second, &id(12)));
    queue_then(
        &profile,
        &second,
        &control(13),
        Admission::Control,
        Some(Trigger::NodeAccepted),
    );
    plant_other_id(&profile, &terminal_name(&second, &id(13)));
    let sent = RawRecords::get(&profile.database, &terminal_name(&second, &id(5)))
        .unwrap()
        .unwrap();
    RawRecords::put(
        &profile.database,
        &format!("outbox.t.v1.short.{}", "0e".repeat(16)),
        &sent,
    )
    .unwrap();
    queue_then(
        &profile,
        &second,
        &control(15),
        Admission::Control,
        Some(Trigger::NodeAccepted),
    );
    queue_then(&profile, &first, &control(15), Admission::Control, None);
    keep(&profile, &first, 16);
    queue_then(&profile, &second, &control(16), Admission::Control, None);
    profile
}

/// The batched read of the delivery states of a page gives, for every id in the
/// order asked, what `state_of_copy` gives for it alone: each family (a pending
/// text, a queued control copy and text, a copy awaiting its acknowledgement,
/// finished records sent, acknowledged and expired), an id no copy has, an id
/// asked twice, an id held by two families (the first family of the order wins:
/// pending, queued, awaiting, finished), a planted name that is not canonical,
/// and a malformed record of each family, whose error is the answer for that id
/// alone.
#[test]
fn the_batched_read_gives_the_state_of_copy_of_every_id() {
    let profile = every_family();
    let ids: Vec<MessageId> = [7, 1, 2, 3, 4, 5, 6, 30, 2, 10, 11, 12, 13, 14, 15, 16]
        .into_iter()
        .map(id)
        .collect();
    let one_by_one: Vec<Result<Option<DeliveryState>, StoreError>> = ids
        .iter()
        .map(|id| state_of_copy(&profile.database, id))
        .collect();
    assert_eq!(
        one_by_one[..8],
        [
            Ok(Some(DeliveryState::Failed(FailureReason::Expired))),
            Ok(Some(DeliveryState::Pending)),
            Ok(Some(DeliveryState::Queued(CopyKind::Control))),
            Ok(Some(DeliveryState::Queued(CopyKind::Message(Round::First)))),
            Ok(Some(DeliveryState::AwaitingAck(Round::First))),
            Ok(Some(DeliveryState::Sent)),
            Ok(Some(DeliveryState::Acknowledged)),
            Ok(None),
        ],
        "the control: each family reads alone"
    );
    assert_eq!(
        one_by_one[9..11],
        [
            Ok(Some(DeliveryState::Pending)),
            Ok(Some(DeliveryState::Queued(CopyKind::Control))),
        ],
        "the control: a pending and a queued copy are read from their names, whatever their values"
    );
    assert!(
        one_by_one[11..13].iter().all(malformed),
        "the control: a malformed record of the awaiting and the finished family is an error alone"
    );
    assert_eq!(
        one_by_one[8],
        Ok(Some(DeliveryState::Queued(CopyKind::Control))),
        "the control: an id asked twice has its state twice"
    );
    assert_eq!(
        one_by_one[13],
        Ok(None),
        "the control: a planted name that is not canonical names no copy"
    );
    assert_eq!(
        one_by_one[14],
        Ok(Some(DeliveryState::Queued(CopyKind::Control))),
        "the control: queued before finished"
    );
    assert_eq!(
        one_by_one[15],
        Ok(Some(DeliveryState::Pending)),
        "the control: pending before queued"
    );

    assert_eq!(states_of_copies(&profile.database, &ids), Ok(one_by_one));
}

/// A database that logs the calls to its backend, the store under it, and the log.
fn recorded_database() -> (Database, MemoryStore, CallLog) {
    let (_, key, _) = crate::test_fixture::real_keys("batch walks unit test password");
    let store = MemoryStore::new();
    let log = CallLog::default();
    let backend = Recording {
        inner: store.handle(Tables::Create).unwrap(),
        log: Arc::clone(&log),
    };
    let database = Database::with_backend(Box::new(backend), &key, Tables::Create).unwrap();
    (database, store, log)
}

/// A page reads the names of each family once, whatever its width, and the value of no queued or
/// pending copy: 50 ids cost four walks, never one walk of the families for each id.
#[test]
fn a_page_of_ids_walks_each_family_once() {
    let (database, _store, log) = recorded_database();
    let address = address_of(1, mothers::device_auth_public_key());
    let settings = OutboxSettings::default();
    for byte in [1, 2] {
        database
            .transaction(|transaction| {
                enqueue_in(
                    transaction,
                    &settings,
                    &address,
                    &control(byte),
                    Admission::Control,
                )
            })
            .unwrap();
    }
    let ids: Vec<MessageId> = (1..=50).map(id).collect();
    log.lock().unwrap().clear();

    let states = states_of_copies(&database, &ids).unwrap();

    let calls = operations(&log.lock().unwrap());
    assert_eq!(
        states
            .iter()
            .filter(|state| matches!(state, Ok(Some(_))))
            .count(),
        2
    );
    assert_eq!(
        calls
            .iter()
            .filter(|call| **call == "names_with_prefix")
            .count(),
        4,
        "one walk of each family: {calls:?}"
    );
    assert_eq!(calls.len(), 4, "no value is read: {calls:?}");
}

/// Has a node take `copy` for `address`: a text then awaits its acknowledgement, a control copy
/// is finished.
fn take(database: &Database, address: &SessionRecordAddress, copy: &QueuedCopy) {
    let settings = OutboxSettings::default();
    let admission = match copy.attempt().kind() {
        CopyKind::Control => Admission::Control,
        CopyKind::Message(_) => Admission::Message,
    };
    database
        .transaction(|transaction| {
            enqueue_in(transaction, &settings, address, copy, admission)?;
            let taken = Trigger::NodeAccepted;
            finish_in(transaction, &settings, address, copy.id(), taken, NOW)
        })
        .unwrap();
}

/// The address of a device of another account than [`address_of`].
fn address_of_a_stranger() -> SessionRecordAddress {
    const OTHER_SEED: &[u8] = b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba01";
    let key = mothers::device_auth_public_key();
    SessionRecordAddress::of(&crate::test_fixture::remote_device(OTHER_SEED, 1, key)).unwrap()
}

/// Two devices of one account and one of another, with awaiting copies (ids 1 and 2, 3 and 4,
/// 5) and one finished copy each (ids 11, 12 and 13).
fn copies_a_node_took(database: &Database) -> [SessionRecordAddress; 3] {
    let key = mothers::device_auth_public_key();
    let devices = [
        address_of(1, key),
        address_of(2, key),
        address_of_a_stranger(),
    ];
    for (device, texts, finished) in [(0, vec![1, 2], 11), (1, vec![3, 4], 12), (2, vec![5], 13)] {
        for byte in texts {
            take(database, &devices[device], &text(byte));
        }
        take(database, &devices[device], &control(finished));
    }
    devices
}

/// The records of the copies of a page are read in one range for each account and family, from
/// the first asked record to the last, and never one by one: a row lists up to 127 copies.
#[test]
fn the_records_of_one_account_are_read_in_one_range_of_each_family() {
    let (database, _store, log) = recorded_database();
    let [first, _, stranger] = copies_a_node_took(&database);
    let ids = [2, 3, 4, 5, 11, 12, 13].map(id);
    log.lock().unwrap().clear();

    let states = states_of_copies(&database, &ids).unwrap();

    let calls = log.lock().unwrap().clone();
    let awaiting = Ok(Some(DeliveryState::AwaitingAck(Round::First)));
    let sent = Ok(Some(DeliveryState::Sent));
    assert_eq!(
        states,
        [awaiting, awaiting, awaiting, awaiting, sent, sent, sent]
    );
    let mut awaiting_ranges = [
        awaiting_name(&first, &id(2)),
        awaiting_name(&stranger, &id(5)),
    ];
    awaiting_ranges.sort();
    let mut finished_ranges = [
        terminal_name(&first, &id(11)),
        terminal_name(&stranger, &id(13)),
    ];
    finished_ranges.sort();
    let ranges: Vec<String> = calls
        .iter()
        .filter(|(operation, _)| *operation == "rows_in_range")
        .map(|(_, name)| name.clone())
        .collect();
    assert_eq!(ranges, [awaiting_ranges, finished_ranges].concat());
    assert_eq!(
        calls.len(),
        4 + ranges.len(),
        "the walks and the ranges only: {calls:?}"
    );
}

#[test]
fn a_malformed_record_between_the_asked_ones_is_no_error_of_theirs() {
    let profile = Profile::new();
    let address = address_of(1, mothers::device_auth_public_key());
    for byte in [1, 2, 3] {
        take(&profile.database, &address, &text(byte));
    }
    plant_other_id(&profile, &awaiting_name(&address, &id(2)));

    let around = states_of_copies(&profile.database, &[id(1), id(3)]).unwrap();
    let all = states_of_copies(&profile.database, &[id(1), id(2), id(3)]).unwrap();

    let awaiting = Ok(Some(DeliveryState::AwaitingAck(Round::First)));
    assert_eq!(around, [awaiting, awaiting]);
    assert_eq!((all[0], all[2]), (awaiting, awaiting));
    assert!(malformed(&all[1]));
}

#[test]
fn an_id_with_two_records_of_one_family_has_the_state_of_the_first_name() {
    let profile = Profile::new();
    let key = mothers::device_auth_public_key();
    let (first, second) = (address_of(1, key), address_of(2, key));
    let (accepted, expired) = (Some(Trigger::NodeAccepted), Some(Trigger::AgeLimit));
    queue_then(&profile, &second, &control(5), Admission::Control, expired);
    queue_then(&profile, &first, &control(5), Admission::Control, accepted);

    let state = state_of_copy(&profile.database, &id(5));

    assert_eq!(state, Ok(Some(DeliveryState::Sent)));
}

/// A record that fails its tag fails the range it is read in: every asked copy of that account in
/// that family has the error, and the copies of another account or family keep their state.
#[test]
fn a_range_that_does_not_read_is_the_error_of_every_copy_asked_in_it() {
    let (database, store, _log) = recorded_database();
    let [_, second, _] = copies_a_node_took(&database);
    let name = awaiting_name(&second, &id(3));
    let backend = store.handle(Tables::Require).unwrap();
    let mut row = backend.read_row(&name).unwrap().unwrap();
    row.value[1] ^= 0xFF;
    store.plant_row(&name, &row).unwrap();

    let states = states_of_copies(&database, &[2, 4, 5, 11].map(id)).unwrap();

    assert_eq!(
        states,
        [
            Err(StoreError::RecordAuthentication),
            Err(StoreError::RecordAuthentication),
            Ok(Some(DeliveryState::AwaitingAck(Round::First))),
            Ok(Some(DeliveryState::Sent)),
        ]
    );
}

/// A page is at most `MAX_PAGE_ROWS` messages: that many ids are answered, one more is refused
/// before any name is read.
#[test]
fn a_call_asks_for_at_most_a_page_of_ids() {
    let profile = Profile::new();
    let page: Vec<MessageId> = (0..100).map(id).collect();
    let too_many: Vec<MessageId> = (0..101).map(id).collect();

    let answered = states_of_copies(&profile.database, &page).unwrap();
    let refused = states_of_copies(&profile.database, &too_many);

    assert_eq!(answered.len(), 100);
    assert_eq!(refused, Err(StoreError::Outbox(OutboxError::TooManyIds)));
}
