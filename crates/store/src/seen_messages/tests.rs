// SPDX-License-Identifier: AGPL-3.0-only
//! The point lookup and the owed ranges over rows that are not what the writer writes: a value of
//! another length or format, an entry in both forms. A lookup of such a row is an error, never
//! "not seen".

use pigeon_core::outbox::{MESSAGE_ID_LEN, MessageId};
use pigeon_crypto::account::ACCOUNT_ID_LEN;
use pigeon_crypto::device::DeviceId;

use super::*;
use crate::database::Database;
use crate::error::SeenMessageError;

const ACCOUNT: AccountBytes = [0x0A; ACCOUNT_ID_LEN];
/// The clock of a test that does not look at it, in unix milliseconds.
const NOW_MS: u64 = 1_000_000;

fn database() -> (tempfile::TempDir, Database) {
    let (_, key, _) = crate::test_fixture::real_keys("seen lookup unit test password");
    let directory = tempfile::tempdir().expect("directory");
    let (_, database) = crate::test_fixture::new_database(&directory, &key);
    (directory, database)
}

fn id(number: u8) -> MessageId {
    MessageId::from_bytes([number; MESSAGE_ID_LEN])
}

fn lookup(database: &Database, number: u8) -> Result<Option<Seen>, StoreError> {
    database.transaction(|transaction| lookup_bytes(transaction, &ACCOUNT, &id(number)))
}

fn plant(database: &Database, form: Form, number: u8, value: &[u8]) {
    RawRecords::put(
        database,
        &names::entry_name(form, &ACCOUNT, &id(number)),
        value,
    )
    .expect("plant");
}

fn is_malformed(result: &Result<Option<Seen>, StoreError>) -> bool {
    matches!(
        result,
        Err(StoreError::SeenMessage(
            SeenMessageError::SeenMessageMalformed
        ))
    )
}

/// The times of a test entry first seen at `first_seen`: its sender time is that in milliseconds.
pub(in crate::seen_messages) const fn times(first_seen: u64) -> record::Times {
    record::Times {
        first_seen,
        sender_time_ms: first_seen.saturating_mul(1_000),
    }
}

fn owed_value(first_seen: u64) -> Vec<u8> {
    record::encode_owed(&OwedAck::new(
        first_seen,
        first_seen * 1_000,
        [9; DEVICE_ADDRESS_HASH_LEN],
        DeviceId::new(4).expect("device"),
        vec![1],
    ))
    .expect("owed")
}

#[test]
fn a_shown_value_of_any_other_length_or_format_is_malformed_never_not_seen() {
    let (_directory, database) = database();
    let valid = record::encode_shown(times(5));
    for length in (0..=20).filter(|length| *length != valid.len()) {
        plant(&database, Form::Shown, 1, &vec![0x01; length]);
        assert!(is_malformed(&lookup(&database, 1)), "length {length}");
    }
    for format in (0..=u8::MAX).filter(|format| *format != 0x02) {
        let mut value = valid;
        value[0] = format;
        plant(&database, Form::Shown, 1, &value);
        assert!(is_malformed(&lookup(&database, 1)), "format {format}");
    }
}

#[test]
fn an_owed_value_of_any_other_length_or_format_is_malformed_never_not_seen() {
    let (_directory, database) = database();
    let valid = owed_value(5);
    for length in 0..=54 {
        plant(&database, Form::Owed, 1, &vec![0x01; length]);
        assert!(is_malformed(&lookup(&database, 1)), "length {length}");
    }
    for format in (0..=u8::MAX).filter(|format| *format != 0x03) {
        let mut value = valid.clone();
        value[0] = format;
        plant(&database, Form::Owed, 1, &value);
        assert!(is_malformed(&lookup(&database, 1)), "format {format}");
    }
    let mut value = valid;
    value[49] = 0;
    plant(&database, Form::Owed, 1, &value);
    assert!(is_malformed(&lookup(&database, 1)), "device id 0");
}

#[test]
fn an_entry_in_both_forms_is_malformed_even_when_each_value_is_valid() {
    let (_directory, database) = database();
    plant(&database, Form::Shown, 1, &record::encode_shown(times(5)));
    plant(&database, Form::Owed, 1, &owed_value(5));
    assert!(is_malformed(&lookup(&database, 1)));
}

/// The rows of one entry that a range read of both forms of the account meets.
fn scan_account(database: &Database) -> scan::Scanned {
    database
        .transaction(|transaction| {
            scan::scan_forms_in(transaction, |form| {
                range_of_prefix(&names::account_prefix(form, &ACCOUNT))
            })
        })
        .expect("scan")
}

#[test]
fn a_range_read_that_meets_an_entry_in_both_forms_keeps_the_owed_row_and_deletes_the_shown_one() {
    let (_directory, database) = database();
    plant(&database, Form::Shown, 1, &record::encode_shown(times(5)));
    plant(&database, Form::Owed, 1, &owed_value(6));
    plant(&database, Form::Shown, 2, &record::encode_shown(times(7)));

    let scanned = scan_account(&database);

    assert_eq!(scanned.removed, 1);
    let kept: Vec<(Form, u64)> = scanned
        .rows
        .iter()
        .map(|row| (row.form, row.times.first_seen))
        .collect();
    assert_eq!(kept, [(Form::Shown, 7), (Form::Owed, 6)]);
    assert!(matches!(lookup(&database, 1), Ok(Some(Seen::Owed(_)))));
}

#[test]
fn the_rebuild_counts_an_entry_that_was_in_both_forms_once() {
    let (_directory, database) = database();
    plant(&database, Form::Shown, 1, &record::encode_shown(times(5)));
    plant(&database, Form::Owed, 1, &owed_value(5));

    database
        .transaction(|transaction| counters::rebuild_in(transaction, NOW_MS))
        .expect("rebuild");

    let counts = database
        .transaction(|transaction| counters::read_in(transaction, &ACCOUNT, NOW_MS))
        .expect("counts");
    assert_eq!((counts.sender, counts.total), (1, 1));
    assert!(matches!(lookup(&database, 1), Ok(Some(Seen::Owed(_)))));
}

#[test]
fn a_malformed_entry_is_not_confused_with_a_valid_one_of_another_id() {
    let (_directory, database) = database();
    plant(&database, Form::Shown, 1, &[0x01]);
    plant(&database, Form::Shown, 2, &record::encode_shown(times(7)));
    assert!(is_malformed(&lookup(&database, 1)));
    assert_eq!(
        lookup(&database, 2),
        Ok(Some(Seen::Shown {
            first_seen: 7,
            sender_time_ms: 7_000
        }))
    );
    assert_eq!(lookup(&database, 3), Ok(None));
}

#[test]
fn an_insert_over_a_malformed_entry_is_an_error_and_writes_nothing() {
    let (_directory, database) = database();
    plant(&database, Form::Shown, 1, &[0x01]);
    let value = record::encode_shown(times(5));
    let result = database.transaction(|transaction| {
        insert_in(
            transaction,
            &ACCOUNT,
            &id(1),
            Form::Shown,
            (&value, 5_000),
            NOW_MS,
        )
    });
    assert_eq!(
        result,
        Err(StoreError::SeenMessage(
            SeenMessageError::SeenMessageMalformed
        ))
    );
    assert_eq!(
        RawRecords::get(&database, &names::counter_name(&ACCOUNT)).expect("read"),
        None
    );
}

#[test]
fn a_settle_or_an_owe_of_a_malformed_entry_is_an_error_and_changes_nothing() {
    let (_directory, database) = database();
    let account = *pigeon_crypto::mothers::account_keys_a()
        .expect("keys")
        .account_id();
    let bytes = *account.as_bytes();
    let owed_name = names::entry_name(Form::Owed, &bytes, &id(1));
    let shown_name = names::entry_name(Form::Shown, &bytes, &id(2));
    RawRecords::put(&database, &owed_name, &[0x01, 2]).expect("plant");
    RawRecords::put(&database, &shown_name, &[0x01, 2]).expect("plant");
    let malformed = Err(StoreError::SeenMessage(
        SeenMessageError::SeenMessageMalformed,
    ));
    assert_eq!(
        database.transaction(|transaction| settle_in(transaction, &account, &id(1), &[1])),
        malformed
    );
    assert_eq!(
        database.transaction(|transaction| owe_in(
            transaction,
            &account,
            &id(2),
            [1; DEVICE_ADDRESS_HASH_LEN],
            DeviceId::new(1).expect("device"),
            &[1],
        )),
        malformed
    );
    assert!(
        RawRecords::get(&database, &owed_name)
            .expect("read")
            .is_some()
    );
    assert!(
        RawRecords::get(&database, &shown_name)
            .expect("read")
            .is_some()
    );
}

#[test]
fn the_owed_range_deletes_a_malformed_entry_and_lists_the_valid_ones() {
    let (_directory, database) = database();
    let account = pigeon_crypto::mothers::account_keys_a().expect("keys");
    let account = *account.account_id();
    let bytes = *account.as_bytes();
    let planted = |number: u8, value: &[u8]| {
        RawRecords::put(
            &database,
            &names::entry_name(Form::Owed, &bytes, &id(number)),
            value,
        )
        .expect("plant");
    };
    planted(1, &owed_value(5));
    planted(2, &[0x01, 2, 3]);
    planted(3, &owed_value(6));
    let listed = database
        .transaction(|transaction| owed_in(transaction, &account, NOW_MS))
        .expect("owed");
    let ids: Vec<_> = listed.iter().map(|(id, _)| *id).collect();
    assert_eq!(ids, vec![id(1), id(3)]);
    assert_eq!(
        RawRecords::get(&database, &names::entry_name(Form::Owed, &bytes, &id(2))).expect("read"),
        None
    );
    // The id it held may have been shown: the floor covers every copy up to the repaired mark,
    // and the two entries that were kept stay.
    let marks = database
        .transaction(|transaction| watermark::marks_in(transaction, &bytes))
        .expect("marks");
    assert_eq!(marks.floor(), Some(NOW_MS + 3_600_000));
    assert!(
        RawRecords::get(&database, &names::entry_name(Form::Owed, &bytes, &id(1)))
            .expect("read")
            .is_some()
    );
}

#[test]
fn a_clean_owed_range_leaves_the_floor_alone() {
    let (_database_directory, database) = database();
    let account = *pigeon_crypto::mothers::account_keys_a()
        .expect("keys")
        .account_id();
    let bytes = *account.as_bytes();
    RawRecords::put(
        &database,
        &names::entry_name(Form::Owed, &bytes, &id(1)),
        &owed_value(5),
    )
    .expect("plant");

    database
        .transaction(|transaction| owed_in(transaction, &account, NOW_MS))
        .expect("owed");

    let marks = database
        .transaction(|transaction| watermark::marks_in(transaction, &bytes))
        .expect("marks");
    assert_eq!(marks.floor(), None);
}

/// The floor after an insert at `first_seen` that rebuilt the counts of an account that holds one
/// malformed row: the repaired mark of the end of that second.
fn floor_after_an_insert_that_met_a_malformed_row(owed: bool) -> Option<u64> {
    let (_directory, database) = database();
    let account = *pigeon_crypto::mothers::account_keys_a()
        .expect("keys")
        .account_id();
    let bytes = *account.as_bytes();
    RawRecords::put(
        &database,
        &names::entry_name(Form::Shown, &bytes, &id(2)),
        &[0x01, 0],
    )
    .expect("plant");
    let first_seen = 5_000;
    database
        .transaction(|transaction| {
            if owed {
                insert_owed_in(
                    transaction,
                    &account,
                    &id(1),
                    &OwedAck::new(
                        first_seen,
                        9_000_000,
                        [3; 32],
                        DeviceId::new(2).expect("device"),
                        vec![1],
                    ),
                )
            } else {
                insert_shown_in(transaction, &account, &id(1), first_seen, 9_000_000)
            }
        })
        .expect("insert");
    database
        .transaction(|transaction| watermark::marks_in(transaction, &bytes))
        .expect("marks")
        .floor()
}

#[test]
fn an_insert_that_deletes_a_malformed_row_repairs_from_the_end_of_the_second_it_was_made_in() {
    let repaired = 5_000 * 1_000 + 999 + 3_600_000;
    assert_eq!(
        floor_after_an_insert_that_met_a_malformed_row(false),
        Some(repaired)
    );
    assert_eq!(
        floor_after_an_insert_that_met_a_malformed_row(true),
        Some(repaired)
    );
}
