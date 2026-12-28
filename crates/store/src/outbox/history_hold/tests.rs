// SPDX-License-Identifier: AGPL-3.0-only
//! What the hold reads of one account: a queued row that may still go out or a pending row, the
//! lowest history index of the awaiting rows, and an awaiting row that is not canonical; the rows
//! of another account are not read, and a run of the prune reads the value of a queued copy once.

use pigeon_core::history::retention::{RetentionSetting, SkipReason};
use pigeon_core::history::settings::HistorySettings;
use pigeon_core::outbox::attempt::Attempt;
use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_core::outbox::state::{Admission, CopyKind, Round, Trigger};
use pigeon_crypto::mothers;
use pigeon_crypto::session::record::SessionRecordAddress;

use super::{HistoryHold, PruneRun, history_hold_in};
use crate::database::conformance::recording::{CallLog, Recording};
use crate::database::conformance::{MemoryStore, Planting};
use crate::database::{Database, RawRecords, Tables};
use crate::error::StoreError;
use crate::history::{PruneStep, SentRow, prune_chunk_in, record_sent, set_retention};
use crate::outbox::names::{awaiting_name, queued_name};
use crate::outbox::test_support::{Profile, account, address_of, id};
use crate::outbox::{
    PendingCopy, QueuedCopy, Route, SealedBlob, enqueue_in, finish_in, keep_pending_in, reseal_in,
};

const NOW: u64 = 1_800_000_000;

fn hold(database: &Database) -> HistoryHold {
    hold_at(database, NOW)
}

fn hold_at(database: &Database, now: u64) -> HistoryHold {
    history_hold_in(
        database,
        &account(),
        &mut PruneRun::new(OutboxSettings::default(), now),
    )
    .unwrap()
}

fn queue(database: &Database, address: &SessionRecordAddress, byte: u8, history_index: u64) {
    let copy = QueuedCopy::new(
        id(byte),
        NOW,
        Route::Mailbox { network: vec![1] },
        Attempt::First { history_index },
        SealedBlob::for_tests(&[1, 2, 3]),
    )
    .unwrap();
    database
        .transaction(|transaction| {
            enqueue_in(
                transaction,
                &OutboxSettings::default(),
                address,
                &copy,
                Admission::Message,
            )
        })
        .unwrap();
}

/// Queues the copy and has a node take it: an awaiting row that reads back `history_index`.
fn awaiting(database: &Database, address: &SessionRecordAddress, byte: u8, history_index: u64) {
    queue(database, address, byte, history_index);
    database
        .transaction(|transaction| {
            finish_in(
                transaction,
                &OutboxSettings::default(),
                address,
                &id(byte),
                Trigger::NodeAccepted,
                NOW + 1,
            )
        })
        .unwrap();
}

fn keep(database: &Database, address: &SessionRecordAddress, byte: u8) {
    let copy = PendingCopy::new(id(byte), NOW, 4, vec![1]).unwrap();
    database
        .transaction(|transaction| {
            keep_pending_in(
                transaction,
                &OutboxSettings::default(),
                &[(address.clone(), copy)],
            )
        })
        .unwrap();
}

#[test]
fn an_account_with_no_outbox_row_holds_nothing() {
    let profile = Profile::new();
    assert_eq!(
        hold(&profile.database),
        HistoryHold {
            unfinished_copy: false,
            floor: None
        }
    );
}

#[test]
fn a_queued_row_is_an_unfinished_copy_and_gives_no_floor() {
    let profile = Profile::new();
    let device = address_of(1, mothers::device_auth_public_key());
    queue(&profile.database, &device, 1, 7);

    assert_eq!(
        hold(&profile.database),
        HistoryHold {
            unfinished_copy: true,
            floor: None
        }
    );
}

#[test]
fn a_pending_row_is_an_unfinished_copy() {
    let profile = Profile::new();
    let device = address_of(1, mothers::device_auth_public_key());
    keep(&profile.database, &device, 1);

    assert_eq!(
        hold(&profile.database),
        HistoryHold {
            unfinished_copy: true,
            floor: None
        }
    );
}

#[test]
fn the_floor_is_the_lowest_history_index_of_the_awaiting_rows_of_every_device() {
    let profile = Profile::new();
    let first = address_of(1, mothers::device_auth_public_key());
    let second = address_of(2, mothers::device_auth_public_key());
    awaiting(&profile.database, &first, 1, 40);
    awaiting(&profile.database, &second, 2, 12);
    awaiting(&profile.database, &first, 3, 90);

    assert_eq!(
        hold(&profile.database),
        HistoryHold {
            unfinished_copy: false,
            floor: Some(12)
        }
    );
}

#[test]
fn a_queued_row_beside_awaiting_rows_keeps_both_facts() {
    let profile = Profile::new();
    let device = address_of(1, mothers::device_auth_public_key());
    awaiting(&profile.database, &device, 1, 5);
    queue(&profile.database, &device, 2, 9);

    assert_eq!(
        hold(&profile.database),
        HistoryHold {
            unfinished_copy: true,
            floor: Some(5)
        }
    );
}

#[test]
fn an_awaiting_row_that_is_not_canonical_is_an_unfinished_copy_and_never_a_floor() {
    let profile = Profile::new();
    let device = address_of(1, mothers::device_auth_public_key());
    awaiting(&profile.database, &device, 1, 30);
    let honest = awaiting_name(&device, &id(1));
    let value = profile.database.get(&honest).unwrap().unwrap().to_vec();
    RawRecords::put(
        &profile.database,
        &awaiting_name(&device, &id(2)),
        &value[..20],
    )
    .unwrap();

    assert_eq!(
        hold(&profile.database),
        HistoryHold {
            unfinished_copy: true,
            floor: Some(30)
        }
    );
}

#[test]
fn a_finished_copy_holds_nothing() {
    let profile = Profile::new();
    let device = address_of(1, mothers::device_auth_public_key());
    awaiting(&profile.database, &device, 1, 3);
    profile
        .database
        .transaction(|transaction| {
            finish_in(
                transaction,
                &OutboxSettings::default(),
                &device,
                &id(1),
                Trigger::Acknowledged,
                NOW + 2,
            )
        })
        .unwrap();

    assert_eq!(
        hold(&profile.database),
        HistoryHold {
            unfinished_copy: false,
            floor: None
        }
    );
}

/// Seals the awaiting copy again and has a node take the new seal: the re-sealed round awaits.
fn resealed(database: &Database, address: &SessionRecordAddress, byte: u8, history_index: u64) {
    awaiting(database, address, byte, history_index);
    let copy = QueuedCopy::new(
        id(byte),
        NOW,
        Route::Mailbox { network: vec![1] },
        Attempt::Reseal { history_index },
        SealedBlob::for_tests(&[1, 2, 3]),
    )
    .unwrap();
    let settings = OutboxSettings::default();
    database
        .transaction(|transaction| {
            reseal_in(transaction, &settings, address, &copy)?;
            finish_in(
                transaction,
                &settings,
                address,
                &id(byte),
                Trigger::NodeAccepted,
                NOW + 1,
            )
        })
        .unwrap();
}

/// Seals the awaiting copy again: the new seal is queued.
fn queued_again(database: &Database, address: &SessionRecordAddress, byte: u8, history_index: u64) {
    awaiting(database, address, byte, history_index);
    let copy = QueuedCopy::new(
        id(byte),
        NOW,
        Route::Mailbox { network: vec![1] },
        Attempt::Reseal { history_index },
        SealedBlob::for_tests(&[1, 2, 3]),
    )
    .unwrap();
    database
        .transaction(|transaction| {
            reseal_in(transaction, &OutboxSettings::default(), address, &copy)
        })
        .unwrap();
}

#[test]
fn a_run_of_the_prune_reads_the_value_of_a_waiting_copy_once_for_all_its_chunks() {
    let (_, key, _) = crate::test_fixture::real_keys("prune reads unit test password");
    let log = CallLog::default();
    let backend = Recording {
        inner: MemoryStore::new().handle(Tables::Create).unwrap(),
        log: std::sync::Arc::clone(&log),
    };
    let database = Database::with_backend(Box::new(backend), &key, Tables::Create).unwrap();
    let device = address_of(1, mothers::device_auth_public_key());
    queued_again(&database, &device, 1, 3);
    queued_again(&database, &device, 2, 4);
    database
        .transaction(|transaction| {
            for time in 0..300 {
                record_sent(
                    transaction,
                    &HistorySettings::default(),
                    &account(),
                    time,
                    b"a text",
                    &SentRow::to_one_device(),
                )?;
            }
            set_retention(transaction, Some(RetentionSetting::new(100).unwrap()))
        })
        .unwrap();
    log.lock().unwrap().clear();
    let settings = OutboxSettings::default();
    let limit = NOW + settings.max_age().as_secs();
    let mut run = PruneRun::new(settings, limit);

    let steps: Vec<Result<PruneStep, StoreError>> = (0..3)
        .map(|_| {
            database.transaction(|transaction| prune_chunk_in(transaction, &account(), &mut run))
        })
        .collect();

    assert_eq!(
        steps,
        [
            Ok(PruneStep::Pruned { rows: 100 }),
            Ok(PruneStep::Pruned { rows: 100 }),
            Ok(PruneStep::Skipped(SkipReason::WithinSetting)),
        ]
    );
    let values = log
        .lock()
        .unwrap()
        .iter()
        .filter(|(operation, name)| *operation == "read_row" && name.starts_with("outbox.q."))
        .count();
    assert_eq!(values, 2, "two copies, three chunks");
}

#[test]
fn a_queued_copy_of_the_re_sealed_round_holds_the_rows_until_its_age_limit() {
    let profile = Profile::new();
    let device = address_of(1, mothers::device_auth_public_key());
    queued_again(&profile.database, &device, 1, 3);
    let limit = NOW + OutboxSettings::default().max_age().as_secs();
    let held = |now| hold_at(&profile.database, now).unfinished_copy;

    assert!(held(limit - 1), "it may still go out");
    assert!(!held(limit), "it is not sent any more");

    // A first copy past its age limit ends at the next drain, and holds until then.
    queue(&profile.database, &device, 2, 9);
    assert!(held(limit), "beside a copy that waits for the inbox");
}

#[test]
fn a_queued_row_of_the_re_sealed_round_that_is_not_canonical_is_an_unfinished_copy() {
    let profile = Profile::new();
    let device = address_of(1, mothers::device_auth_public_key());
    let kind = CopyKind::Message(Round::Reseal);
    RawRecords::put(
        &profile.database,
        &queued_name(&device, 1, kind, &id(1)),
        &[1, 2, 3],
    )
    .unwrap();

    let limit = NOW + OutboxSettings::default().max_age().as_secs();
    assert!(hold_at(&profile.database, limit).unfinished_copy);
}

#[test]
fn an_awaiting_copy_that_can_no_longer_be_sealed_again_does_not_hold_the_retention() {
    let profile = Profile::new();
    let device = address_of(1, mothers::device_auth_public_key());
    // The re-sealed round has no later seal, whatever its age.
    resealed(&profile.database, &device, 1, 3);
    awaiting(&profile.database, &device, 2, 20);
    let age_limit = NOW + 1 + OutboxSettings::default().max_age().as_secs();

    for (what, now, floor) in [
        ("one second below the age limit", age_limit - 1, Some(20)),
        ("at the age limit", age_limit, None),
    ] {
        assert_eq!(
            hold_at(&profile.database, now),
            HistoryHold {
                unfinished_copy: false,
                floor
            },
            "{what}"
        );
    }
}
