// SPDX-License-Identifier: AGPL-3.0-only
//! The rows only the unit tests can plant: an awaiting name or value that is not canonical is
//! never returned and is deleted by the read of its address, an awaiting name that no account
//! owns is deleted by the account listing, and an account drop deletes it with no finished
//! record.

use pigeon_core::outbox::attempt::Attempt;
use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_core::outbox::state::{Admission, DropReason, Trigger};
use pigeon_crypto::mothers;
use pigeon_crypto::session::record::SessionRecordAddress;

use super::awaiting_of_address;
use crate::database::{Database, RawRecords};
use crate::outbox::names::awaiting_name;
use crate::outbox::test_support::{Profile, account, address_of, id};
use crate::outbox::{
    QueuedCopy, Route, drop_queued_for_account, enqueue_in, finish_in, queued_accounts,
};

const NOW: u64 = 1_800_000_000;

/// Queues message copy `byte` for `address` and has a node take it: one awaiting row.
fn awaiting(database: &Database, address: &SessionRecordAddress, byte: u8) {
    let copy = QueuedCopy::new(
        id(byte),
        NOW,
        Route::Mailbox { network: vec![1] },
        Attempt::First { history_index: 3 },
        vec![1, 2, 3],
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
                NOW + 1,
            )
        })
        .unwrap();
}

fn awaiting_names(database: &Database) -> Vec<String> {
    database.names_with_prefix("outbox.s.v1.").unwrap()
}

#[test]
fn the_read_of_an_address_returns_its_canonical_records_in_name_order() {
    let profile = Profile::new();
    let device = address_of(1, mothers::device_auth_public_key());
    let other = address_of(2, mothers::device_auth_public_key());
    for byte in [9, 2] {
        awaiting(&profile.database, &device, byte);
    }
    awaiting(&profile.database, &other, 5);

    let read = awaiting_of_address(&profile.database, &device).unwrap();

    let ids: Vec<_> = read.records.iter().map(|record| *record.id()).collect();
    assert_eq!(ids, [id(2), id(9)]);
    assert_eq!(read.malformed_deleted, 0);
    assert_eq!(awaiting_names(&profile.database).len(), 3);
}

#[test]
fn a_row_that_is_not_the_record_its_name_says_is_deleted_by_the_read_of_its_address() {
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

    let read = awaiting_of_address(&profile.database, &device).unwrap();

    assert_eq!(read.records.len(), 1);
    assert_eq!(read.records[0].id(), &id(1));
    assert_eq!(read.malformed_deleted, 3);
    assert_eq!(awaiting_names(&profile.database), [honest]);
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
