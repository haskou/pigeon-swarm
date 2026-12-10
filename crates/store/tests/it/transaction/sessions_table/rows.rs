// SPDX-License-Identifier: AGPL-3.0-only
//! The row of a device: its name, the byte-for-byte record, replacement, the read-only table and deletion.

use super::Profile;
use super::support::{address, device, stored};
use pigeon_crypto::session::record::{SessionRecordStore as _, StoredRowReader};
use pigeon_store::error::{ContactError, SessionError, StoreError};
use pigeon_store::sessions::{SessionRows, SessionTable, delete_in, row_name};

#[test]
fn a_device_with_no_row_reads_as_no_record() {
    let profile = Profile::new();
    let table = SessionTable::new(&profile.database);

    let read = table
        .read_record(&address(&device(1)), StoredRowReader::for_a_store_double())
        .unwrap();

    assert!(read.is_none());
}

#[test]
fn the_row_of_a_device_is_named_after_its_address_in_the_sessions_namespace() {
    let device = device(1);

    let name = row_name(&address(&device));

    assert!(name.starts_with("session.v1."));
    assert!(name.ends_with(&format!(".{}", device.device_id().get())));
}

#[test]
fn a_record_written_in_a_transaction_is_stored_byte_for_byte_and_read_back() {
    let profile = Profile::new();
    let address = address(&device(1));

    profile
        .database
        .transaction(|transaction| {
            SessionRows::new(transaction)
                .write_record(&address, b"\x02 the opaque record")
                .map_err(|_| StoreError::Session(SessionError::SessionRecordNotWritten))
        })
        .unwrap();

    assert_eq!(
        stored(&profile, &address).as_deref(),
        Some(&b"\x02 the opaque record"[..])
    );
    let table = SessionTable::new(&profile.database);
    assert!(
        table
            .read_record(&address, StoredRowReader::for_a_store_double())
            .unwrap()
            .is_some()
    );
}

#[test]
fn a_stored_record_survives_closing_and_opening_the_database() {
    let mut profile = Profile::new();
    let address = address(&device(1));
    profile
        .database
        .transaction(|transaction| {
            SessionRows::new(transaction)
                .write_record(&address, b"\x01 kept")
                .map_err(|_| StoreError::Session(SessionError::SessionRecordNotWritten))
        })
        .unwrap();

    profile.restart();

    assert_eq!(
        stored(&profile, &address).as_deref(),
        Some(&b"\x01 kept"[..])
    );
}

#[test]
fn a_second_write_replaces_the_row_and_leaves_one() {
    let profile = Profile::new();
    let address = address(&device(1));

    profile
        .database
        .transaction(|transaction| {
            let mut rows = SessionRows::new(transaction);
            rows.write_record(&address, b"\x01 first")
                .map_err(|_| StoreError::Session(SessionError::SessionRecordNotWritten))?;
            rows.write_record(&address, b"\x02 second")
                .map_err(|_| StoreError::Session(SessionError::SessionRecordNotWritten))
        })
        .unwrap();

    assert_eq!(
        stored(&profile, &address).as_deref(),
        Some(&b"\x02 second"[..])
    );
    assert_eq!(
        profile
            .database
            .names_with_prefix("session.v1.")
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn rows_of_two_devices_are_independent() {
    let profile = Profile::new();
    let (first, second) = (address(&device(1)), address(&device(2)));

    profile
        .database
        .transaction(|transaction| {
            SessionRows::new(transaction)
                .write_record(&first, b"\x02 of the first")
                .map_err(|_| StoreError::Session(SessionError::SessionRecordNotWritten))
        })
        .unwrap();

    assert!(stored(&profile, &first).is_some());
    assert!(stored(&profile, &second).is_none());
}

#[test]
fn an_empty_record_is_refused_and_nothing_is_stored() {
    let profile = Profile::new();
    let address = address(&device(1));

    let outcome = profile.database.transaction(|transaction| {
        SessionRows::new(transaction)
            .write_record(&address, b"")
            .map_err(|_| StoreError::Session(SessionError::SessionRecordNotWritten))
    });

    assert_eq!(
        outcome,
        Err(StoreError::Session(SessionError::SessionRecordNotWritten))
    );
    assert!(stored(&profile, &address).is_none());
}

#[test]
fn a_transaction_that_fails_after_the_write_stores_no_row() {
    let profile = Profile::new();
    let address = address(&device(1));

    let outcome: Result<(), StoreError> = profile.database.transaction(|transaction| {
        SessionRows::new(transaction)
            .write_record(&address, b"\x02 never kept")
            .map_err(|_| StoreError::Session(SessionError::SessionRecordNotWritten))?;
        // A later step of the same transaction loses its compare-and-swap.
        Err(StoreError::Contact(ContactError::ContactChanged))
    });

    assert_eq!(
        outcome,
        Err(StoreError::Contact(ContactError::ContactChanged))
    );
    assert!(stored(&profile, &address).is_none());
}

#[test]
fn a_read_inside_the_transaction_sees_its_own_write() {
    let profile = Profile::new();
    let address = address(&device(1));

    let seen = profile
        .database
        .transaction::<_, StoreError>(|transaction| {
            let mut rows = SessionRows::new(transaction);
            rows.write_record(&address, b"\x02 written")
                .map_err(|_| StoreError::Session(SessionError::SessionRecordNotWritten))?;
            Ok(rows
                .read_record(&address, StoredRowReader::for_a_store_double())
                .unwrap()
                .is_some())
        })
        .unwrap();

    assert!(seen);
}

#[test]
fn the_read_only_table_refuses_every_write_and_stores_nothing() {
    let profile = Profile::new();
    let address = address(&device(1));
    let mut table = SessionTable::new(&profile.database);

    let refused = table.write_record(&address, b"\x02 not through here");

    assert!(refused.is_err());
    assert!(stored(&profile, &address).is_none());
}

#[test]
fn a_deleted_row_reads_as_no_record_and_only_that_row_goes() {
    let profile = Profile::new();
    let (kept, removed) = (address(&device(1)), address(&device(2)));
    profile
        .database
        .transaction(|transaction| {
            let mut rows = SessionRows::new(transaction);
            rows.write_record(&kept, b"\x02 kept")
                .map_err(|_| StoreError::Session(SessionError::SessionRecordNotWritten))?;
            rows.write_record(&removed, b"\x02 removed")
                .map_err(|_| StoreError::Session(SessionError::SessionRecordNotWritten))
        })
        .unwrap();

    let was_there = profile
        .database
        .transaction(|transaction| delete_in(transaction, &removed))
        .unwrap();

    assert!(was_there);
    assert!(stored(&profile, &removed).is_none());
    assert!(stored(&profile, &kept).is_some());
}
