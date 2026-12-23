// SPDX-License-Identifier: AGPL-3.0-only
//! What the hold reads of one account: a queued or pending row, the lowest history index of the
//! awaiting rows, and an awaiting row that is not canonical; the rows of another account are not
//! read.

use pigeon_core::outbox::attempt::Attempt;
use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_core::outbox::state::{Admission, Trigger};
use pigeon_crypto::mothers;
use pigeon_crypto::session::record::SessionRecordAddress;

use super::{HistoryHold, history_hold_in};
use crate::database::{Database, RawRecords};
use crate::outbox::names::awaiting_name;
use crate::outbox::test_support::{Profile, account, address_of, id};
use crate::outbox::{
    PendingCopy, QueuedCopy, Route, enqueue_in, finish_in, keep_pending_in, reseal_in,
};

const NOW: u64 = 1_800_000_000;

fn hold(database: &Database) -> HistoryHold {
    hold_at(database, NOW)
}

fn hold_at(database: &Database, now: u64) -> HistoryHold {
    history_hold_in(database, &account(), &OutboxSettings::default(), now).unwrap()
}

fn queue(database: &Database, address: &SessionRecordAddress, byte: u8, history_index: u64) {
    let copy = QueuedCopy::new(
        id(byte),
        NOW,
        Route::Mailbox { network: vec![1] },
        Attempt::First { history_index },
        vec![1, 2, 3],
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
        vec![1, 2, 3],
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
